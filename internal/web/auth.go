package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	cookieName = "nakadi"
	sessionFor = 12 * time.Hour // without a request
	hashRounds = 600_000
	freeTries  = 5
	maxLock    = 5 * time.Minute
)

// secrets is what auth.json holds.
type secrets struct {
	Salt   string `json:"salt"`
	Hash   string `json:"hash"`
	Rounds int    `json:"rounds"`
	Upload string `json:"uploadToken"` // lets curl upload, and nothing else
}

type tries struct {
	n     int
	until time.Time
}

// Auth checks the password and remembers who is signed in.
type Auth struct {
	Off  bool // no password, only for this computer
	file string

	mu       sync.Mutex
	sec      secrets
	stamp    time.Time // of auth.json, "nakadi passwd" may change it while we run
	sessions map[[32]byte]time.Time
	failed   map[string]*tries
	busy     chan struct{} // the hash is slow on purpose; do not let strangers use all cores
}

// OpenAuth reads auth.json. When there is none, it makes a password and
// returns it, so that it can be shown once.
func OpenAuth(dir string) (a *Auth, first string, err error) {
	a = &Auth{file: filepath.Join(dir, "auth.json"), sessions: map[[32]byte]time.Time{}, failed: map[string]*tries{}, busy: make(chan struct{}, 2)}
	err = a.load()
	if errors.Is(err, os.ErrNotExist) {
		first = word(4) + "-" + word(4) + "-" + word(4) + "-" + word(4)
		return a, first, a.SetPassword(first)
	}
	return a, "", err
}

// load reads auth.json when it changed, and then signs everybody out.
func (a *Auth) load() error {
	st, err := os.Stat(a.file)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if st.ModTime().Equal(a.stamp) {
		return nil
	}
	b, err := os.ReadFile(a.file)
	if err != nil {
		return err
	}
	var s secrets
	if err := json.Unmarshal(b, &s); err != nil || s.Hash == "" || s.Rounds < 1 {
		return errors.New("auth.json cannot be read; delete it to get a new password")
	}
	a.sec, a.stamp, a.sessions = s, st.ModTime(), map[[32]byte]time.Time{}
	return nil
}

// word is n random letters and digits that cannot be mistaken for others.
func word(n int) string {
	const abc = "abcdefghjkmnpqrstuvwxyz23456789" // 31
	out := make([]byte, 0, n)
	b := make([]byte, 1)
	for len(out) < n {
		rand.Read(b)
		if int(b[0]) < 248 { // 8 x 31, no letter comes more often
			out = append(out, abc[int(b[0])%31])
		}
	}
	return string(out)
}

// SetPassword stores a new password and signs everybody out.
func (a *Auth) SetPassword(p string) error {
	if len([]rune(p)) < 10 {
		return errors.New("the password needs at least 10 characters")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	a.mu.Lock()
	defer a.mu.Unlock()
	s := secrets{Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(pbkdf2([]byte(p), salt, hashRounds)), Rounds: hashRounds, Upload: a.sec.Upload}
	if s.Upload == "" {
		s.Upload = word(32)
	}
	b, _ := json.MarshalIndent(s, "", " ")
	if err := os.WriteFile(a.file+".tmp", append(b, '\n'), 0o600); err != nil {
		return err
	}
	sameOwner(a.file+".tmp", filepath.Dir(a.file)) // root may set the password of a service
	if err := os.Rename(a.file+".tmp", a.file); err != nil {
		return err
	}
	a.sec, a.sessions = s, map[[32]byte]time.Time{}
	if st, err := os.Stat(a.file); err == nil {
		a.stamp = st.ModTime()
	}
	return nil
}

// pbkdf2 is PBKDF2 with HMAC-SHA-256 and a 32-byte key, RFC 8018.
func pbkdf2(password, salt []byte, rounds int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	var one [4]byte
	binary.BigEndian.PutUint32(one[:], 1)
	mac.Write(one[:])
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < rounds; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		subtle.XORBytes(out, out, u)
	}
	return out
}

// UploadToken is the key for uploads from a shell.
func (a *Auth) UploadToken() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sec.Upload
}

func (a *Auth) mayUpload(r *http.Request) bool {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(t), []byte(a.UploadToken())) == 1
}

// locked tells how long an address has to wait before the next try.
func (a *Auth) locked(ip string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.failed[ip]; t != nil {
		return time.Until(t.until)
	}
	return 0
}

func (a *Auth) miss(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.failed) > 10_000 {
		now := time.Now()
		for k, t := range a.failed {
			if now.After(t.until) {
				delete(a.failed, k)
			}
		}
	}
	t := a.failed[ip]
	if t == nil {
		t = &tries{}
		a.failed[ip] = t
	}
	if t.n++; t.n >= freeTries {
		t.until = time.Now().Add(min(time.Second<<min(t.n-freeTries+1, 20), maxLock))
	}
}

// check verifies the password and starts a session.
func (a *Auth) check(password, ip string) (session string, ok bool) {
	a.busy <- struct{}{}
	defer func() { <-a.busy }()
	if err := a.load(); err != nil {
		log.Print(err)
	}
	a.mu.Lock()
	s := a.sec
	a.mu.Unlock()
	salt, _ := hex.DecodeString(s.Salt)
	want, _ := hex.DecodeString(s.Hash)
	if len(password) > 1024 || subtle.ConstantTimeCompare(pbkdf2([]byte(password), salt, s.Rounds), want) != 1 {
		a.miss(ip)
		return "", false
	}
	b := make([]byte, 32)
	rand.Read(b)
	session = base64.RawURLEncoding.EncodeToString(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.failed, ip)
	now := time.Now()
	for k, t := range a.sessions {
		if now.After(t) {
			delete(a.sessions, k)
		}
	}
	a.sessions[sha256.Sum256([]byte(session))] = now.Add(sessionFor)
	return session, true
}

func (a *Auth) signedIn(r *http.Request) bool {
	if a.Off {
		return true
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	k := sha256.Sum256([]byte(c.Value))
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.sessions[k]
	if !ok || time.Now().After(t) {
		delete(a.sessions, k)
		return false
	}
	a.sessions[k] = time.Now().Add(sessionFor)
	return true
}

func (a *Auth) signOut(r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, sha256.Sum256([]byte(c.Value)))
		a.mu.Unlock()
	}
}

// clientIP is the address of the caller. A header from a proxy counts only
// when the proxy runs on this machine.
func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if p := net.ParseIP(ip); p != nil && p.IsLoopback() {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			last := strings.TrimSpace(f[strings.LastIndexByte(f, ',')+1:])
			if net.ParseIP(last) != nil {
				return last
			}
		}
	}
	return ip
}
