package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"nakadi/internal/store"
	"nakadi/internal/testcap"
)

// RFC 7914, section 11
func TestPBKDF2(t *testing.T) {
	if got := hex.EncodeToString(pbkdf2([]byte("passwd"), []byte("salt"), 1)); got != "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" {
		t.Error(got)
	}
	if got := hex.EncodeToString(pbkdf2([]byte("Password"), []byte("NaCl"), 80000)); got != "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56" {
		t.Error(got)
	}
}

type client struct {
	t   *testing.T
	srv *httptest.Server
	jar http.CookieJar
	c   *http.Client
}

func start(t *testing.T, change func(*Server)) (*client, *Server, string) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	dir := t.TempDir()
	st, err := store.Open(ctx, dir, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	a, first, err := OpenAuth(dir)
	if err != nil || len(first) != 19 {
		t.Fatal(first, err)
	}
	s := &Server{Store: st, Auth: a, MaxUpload: 1 << 20, KeepDays: 7, Version: "test"}
	if change != nil {
		change(s)
	}
	h, err := s.Handler(fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}, "js/a.js": {Data: []byte("1")}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(func() { srv.Close(); stop() })
	return &client{t: t, srv: srv, c: srv.Client()}, s, first
}

func (c *client) do(method, path string, body io.Reader, head ...string) (int, string, http.Header) {
	c.t.Helper()
	r, _ := http.NewRequest(method, c.srv.URL+path, body)
	for i := 0; i+1 < len(head); i += 2 {
		if head[i] == "Host" {
			r.Host = head[i+1]
			continue
		}
		r.Header.Set(head[i], head[i+1])
	}
	x, err := c.c.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer x.Body.Close()
	b, _ := io.ReadAll(x.Body)
	return x.StatusCode, string(b), x.Header
}

func capture() []byte {
	c := testcap.New()
	c.Talk("192.168.0.2", 50000, "10.20.30.40", 443, []byte("a"), []byte("b"))
	c.Talk("172.16.0.100", 50000, "10.20.30.40", 8080, []byte("a"), []byte("b"))
	return c.Bytes()
}

func TestDoorIsClosed(t *testing.T) {
	c, _, pass := start(t, nil)
	for _, p := range []string{"GET /api/captures", "GET /api/captures/x", "GET /api/captures/x/graph", "GET /api/captures/x/every", "GET /api/captures/x/rows", "GET /api/captures/x/export/csv", "GET /api/captures/x/findings", "GET /api/captures/x/suggest",
		"GET /api/captures/x/connections", "GET /api/compare/a/b", "GET /api/names", "POST /api/captures", "PATCH /api/captures/x", "DELETE /api/captures/x", "PUT /api/names", "PUT /api/upload/a.pcap"} {
		m, path, _ := strings.Cut(p, " ")
		if code, body, _ := c.do(m, path, strings.NewReader("{}")); code != 401 {
			t.Errorf("%s answers %d %s", p, code, body)
		}
	}
	if code, body, h := c.do("GET", "/", nil); code != 200 || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Error(code, body, h)
	}
	if code, body, _ := c.do("GET", "/api/me", nil); code != 200 || strings.Contains(body, "token") {
		t.Error(code, body)
	}
	if code, _, _ := c.do("POST", "/api/login", strings.NewReader(`{"password":"wrong-password"}`)); code != 403 {
		t.Error(code)
	}
	code, _, h := c.do("POST", "/api/login", strings.NewReader(`{"password":"`+pass+`"}`))
	cookie := h.Get("Set-Cookie")
	if code != 200 || !strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=Strict") {
		t.Fatal(code, cookie)
	}
	in, _, _ := strings.Cut(cookie, ";")
	if code, body, _ := c.do("GET", "/api/captures", nil, "Cookie", in); code != 200 || strings.TrimSpace(body) != "[]" {
		t.Error(code, body)
	}
	for _, x := range [][]string{{"Origin", "https://evil.example"}, {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "null"}} {
		if code, _, _ := c.do("PUT", "/api/names", strings.NewReader(`{"text":""}`), append([]string{"Cookie", in}, x...)...); code != 403 {
			t.Errorf("%v: %d", x, code)
		}
	}
	c.do("POST", "/api/logout", nil, "Cookie", in)
	if code, _, _ := c.do("GET", "/api/captures", nil, "Cookie", in); code != 401 {
		t.Error("the session lives on after signing out")
	}
}

func TestGuessingIsSlow(t *testing.T) {
	c, _, pass := start(t, nil)
	for i := 0; i < freeTries; i++ {
		c.do("POST", "/api/login", strings.NewReader(`{"password":"no"}`))
	}
	code, body, h := c.do("POST", "/api/login", strings.NewReader(`{"password":"`+pass+`"}`))
	if code != 429 || h.Get("Retry-After") == "" {
		t.Error(code, body)
	}
	// the lock belongs to one address; a proxy on this machine tells which one
	if code, _, _ := c.do("POST", "/api/login", strings.NewReader(`{"password":"`+pass+`"}`), "X-Forwarded-For", "1.1.1.1, 203.0.113.5"); code != 200 {
		t.Error(code)
	}
}

func TestUploadToken(t *testing.T) {
	c, s, _ := start(t, nil)
	auth := "Bearer " + s.Auth.UploadToken()
	code, body, _ := c.do("PUT", "/api/upload/srv.pcap", bytes.NewReader(capture()), "Authorization", auth)
	var got struct{ ID, Open string }
	json.Unmarshal([]byte(body), &got)
	if code != 200 || got.ID == "" || !strings.HasSuffix(got.Open, "/#/c/"+got.ID) {
		t.Fatal(code, body)
	}
	if code, _, _ := c.do("GET", "/api/captures/"+got.ID+"/rows", nil, "Authorization", auth); code != 401 {
		t.Error("the upload token can read")
	}
	if code, body, _ := c.do("PUT", "/api/upload/big.pcap", bytes.NewReader(make([]byte, 2<<20)), "Authorization", auth); code != 413 {
		t.Error(code, body)
	}
	if code, body, _ := c.do("PUT", "/api/upload/x.txt", strings.NewReader("no capture at all"), "Authorization", auth); code != 400 || !strings.Contains(body, "tcpdump -w") {
		t.Error(code, body)
	}
	if code, _, _ := c.do("PUT", "/api/upload/srv.pcap", bytes.NewReader(capture()), "Authorization", "Bearer nonsense"); code != 401 {
		t.Error(code)
	}
}

// slow gives its bytes in three parts, with a pause between them.
type slow struct {
	b []byte
	n int
}

func (s *slow) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	if s.n++; s.n > 1 {
		time.Sleep(400 * time.Millisecond)
	}
	n := copy(p, s.b[:min(len(s.b), len(s.b)/2+200)])
	s.b = s.b[n:]
	return n, nil
}

func TestSlowUploadsAreNotCut(t *testing.T) {
	a, r := askWithin, replyWithin
	askWithin, replyWithin = 200*time.Millisecond, 600*time.Millisecond
	defer func() { askWithin, replyWithin = a, r }()
	c, _, _ := start(t, func(s *Server) { s.Auth.Off = true })
	if code, body, _ := c.do("PUT", "/api/upload/srv.pcap", &slow{b: capture()}); code != 200 {
		t.Error(code, body)
	}
	var form bytes.Buffer
	m := multipart.NewWriter(&form)
	w, _ := m.CreateFormFile("file", "srv.pcap")
	w.Write(capture())
	m.Close()
	if code, body, _ := c.do("POST", "/api/captures", &slow{b: form.Bytes()}, "Content-Type", m.FormDataContentType()); code != 200 {
		t.Error(code, body)
	}
	// but a small question that never ends is cut
	r1, w1 := io.Pipe()
	go func() { w1.Write([]byte("{")); time.Sleep(time.Second); w1.Close() }()
	req, _ := http.NewRequest("PUT", c.srv.URL+"/api/names", r1)
	t0 := time.Now()
	if x, err := c.c.Do(req); err == nil {
		x.Body.Close()
		if x.StatusCode == 200 {
			t.Error("half a question was answered")
		}
	}
	if d := time.Since(t0); d > 900*time.Millisecond {
		t.Errorf("it took %v", d)
	}
}

func TestDownloadsMayPause(t *testing.T) {
	r := replyWithin
	replyWithin = 150 * time.Millisecond
	defer func() { replyWithin = r }()
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NewResponseController(w).SetWriteDeadline(time.Now().Add(replyWithin))
			l := &lazy{steady: download(w)}
			for i := 0; i < 3; i++ {
				time.Sleep(2 * replyWithin)
				l.Write(bytes.Repeat([]byte{'x'}, 100_000))
			}
			l.done(nil)
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		x, err := srv.Client().Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(x.Body)
		if x.Body.Close(); err != nil || len(b) != 300_000 || (x.ProtoMajor == 2) != h2 {
			t.Errorf("%s: %d bytes, %v", x.Proto, len(b), err)
		}
		srv.Close()
	}
}

func TestQuestions(t *testing.T) {
	c, _, _ := start(t, func(s *Server) { s.Auth.Off = true })
	var form bytes.Buffer
	m := multipart.NewWriter(&form)
	w, _ := m.CreateFormFile("file", `..\..\srv.pcap`)
	w.Write(capture())
	m.Close()
	code, body, _ := c.do("POST", "/api/captures", &form, "Content-Type", m.FormDataContentType())
	var in store.Info
	json.Unmarshal([]byte(body), &in)
	if code != 200 || in.Name != "srv.pcap" {
		t.Fatal(code, body)
	}
	base := "/api/captures/" + in.ID
	for i := 0; i < 100; i++ {
		if code, body, _ = c.do("GET", base+"/graph?q=dst:10.20.30.40&src=10&ports=9&dst=3", nil); code != 202 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	var g struct {
		Graph struct {
			Focus struct{ Dir string }
			Ports []struct {
				Port int
				Srcs int
			}
		}
	}
	if err := json.Unmarshal([]byte(body), &g); err != nil || code != 200 || g.Graph.Focus.Dir != "in" || len(g.Graph.Ports) != 2 || g.Graph.Ports[0].Port != 443 {
		t.Fatal(code, body)
	}
	if code, body, _ := c.do("GET", base+"/rows?q=port:8080", nil); code != 200 || !strings.Contains(body, `"src":"172.16.0.100"`) || strings.Contains(body, "192.168.0.2") {
		t.Error(code, body)
	}
	if code, body, _ := c.do("GET", base+"/rows?q=port:zzz", nil); code != 400 || !strings.Contains(body, "is not a port") {
		t.Error(code, body)
	}
	if code, body, _ := c.do("GET", base+"/every?q=dst:10.20.30.40", nil); code != 200 || !strings.Contains(body, `"dir":"in"`) || !strings.Contains(body, `"a":"172.16.0.100"`) || !strings.Contains(body, `"a":"192.168.0.2"`) || !strings.Contains(body, `"total":2`) {
		t.Error(code, body)
	}
	if code, body, _ := c.do("GET", base+"/every?q=dst:10.20.30.40&limit=1", nil); code != 200 || strings.Count(body, `"a":"`) != 1 || !strings.Contains(body, `"total":2`) {
		t.Error(code, body)
	}
	if code, body, _ := c.do("GET", base+"/every?q=dst:9.9.9.9", nil); code != 200 || !strings.Contains(body, `"parts":[]`) {
		t.Error(code, body)
	}
	for f, want := range map[string]string{"csv": "srv_10.20.30.40.csv", "xlsx": "srv_10.20.30.40.xlsx", "txt": "srv_10.20.30.40.txt", "json": "srv_10.20.30.40.json", "html": "srv_10.20.30.40.html", "iptables": "srv_10.20.30.40.sh", "nft": "srv_10.20.30.40.nft", "pcap": "srv_10.20.30.40.pcap"} {
		code, body, h := c.do("GET", base+"/export/"+f+"?q=dst:10.20.30.40&tz=Asia/Tbilisi", nil)
		if code != 200 || len(body) < 100 || !strings.Contains(h.Get("Content-Disposition"), want) {
			t.Errorf("%s: %d, %d bytes, %s", f, code, len(body), h.Get("Content-Disposition"))
		}
	}
	if code, _, _ := c.do("GET", base+"/export/exe", nil); code != 404 {
		t.Error(code)
	}
	if code, _, _ := c.do("GET", "/api/captures/..%2f..%2fauth.json/rows", nil); code != 404 {
		t.Error(code)
	}
	if code, _, _ := c.do("GET", "/..%2f..%2fetc/passwd", nil); code != 404 {
		t.Error(code)
	}
}

// Without a password only this computer may ask, and not under a foreign name.
func TestLocalOnly(t *testing.T) {
	c, _, _ := start(t, func(s *Server) { s.Auth.Off, s.LocalOnly = true, true })
	if code, _, _ := c.do("GET", "/api/captures", nil); code != 200 {
		t.Error(code)
	}
	if code, _, _ := c.do("GET", "/api/captures", nil, "Host", "evil.example:8090"); code != 421 {
		t.Error(code)
	}
}

func TestNewPasswordWhileRunning(t *testing.T) {
	dir := t.TempDir()
	a, first, _ := OpenAuth(dir)
	token := a.UploadToken()
	if _, ok := a.check(first, "x"); !ok {
		t.Fatal("the first password does not work")
	}
	time.Sleep(20 * time.Millisecond)
	b, _, err := OpenAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetPassword("short"); err == nil {
		t.Error("a short password was accepted")
	}
	if err := b.SetPassword("a better password"); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.check(first, "x"); ok {
		t.Error("the old password still works")
	}
	if _, ok := a.check("a better password", "x"); !ok || a.UploadToken() != token {
		t.Error("the new password does not work, or the upload token changed")
	}
}
