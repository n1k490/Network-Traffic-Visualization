// Package web is the HTTP side: the pages, and the API behind them.
package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"nakadi/internal/query"
	"nakadi/internal/store"
)

// Server answers the browser.
type Server struct {
	Store     *store.Store
	Auth      *Auth
	MaxUpload int64 // bytes, 0 for no limit
	KeepDays  float64
	Version   string
	LocalOnly bool // listens on this computer only

	files map[string]*asset
}

type asset struct {
	body, packed []byte
	mime, tag    string
}

// How long a request may take to arrive and an answer to leave. Uploads and
// exports set their own limits.
var (
	askWithin   = 30 * time.Second
	replyWithin = 2 * time.Minute
)

const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// Handler builds the routes. files holds the pages.
func (s *Server) Handler(files fs.FS) (http.Handler, error) {
	s.files = map[string]*asset{}
	err := fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		a := &asset{body: b, tag: `"` + base64.RawURLEncoding.EncodeToString(sum[:12]) + `"`, mime: kind(name)}
		if !strings.HasSuffix(name, ".woff2") {
			a.packed = pack(b, gzip.BestCompression)
		}
		s.files["/"+name] = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	if s.files["/index.html"] == nil {
		return nil, errors.New("the pages are missing from the program")
	}

	mux := http.NewServeMux()
	open := func(p string, h func(http.ResponseWriter, *http.Request) error) { mux.Handle(p, s.wrap(h, false)) }
	closed := func(p string, h func(http.ResponseWriter, *http.Request) error) { mux.Handle(p, s.wrap(h, true)) }
	open("GET /", s.page)
	open("GET /api/me", s.me)
	open("POST /api/login", s.login)
	open("POST /api/logout", s.logout)
	open("PUT /api/upload/", s.putUpload)
	open("PUT /api/upload/{name}", s.putUpload)
	open("POST /api/upload/{name}", s.putUpload)
	closed("GET /api/captures", s.list)
	closed("POST /api/captures", s.upload)
	closed("GET /api/captures/{id}", s.capture)
	closed("PATCH /api/captures/{id}", s.change)
	closed("DELETE /api/captures/{id}", s.remove)
	closed("GET /api/captures/{id}/graph", s.graph)
	closed("GET /api/captures/{id}/every", s.every)
	closed("GET /api/captures/{id}/rows", s.rows)
	closed("GET /api/captures/{id}/connections", s.connections)
	closed("GET /api/captures/{id}/suggest", s.suggest)
	closed("GET /api/captures/{id}/findings", s.findings)
	closed("GET /api/captures/{id}/export/{format}", s.export)
	closed("POST /api/captures/{id}/export/{format}", s.export)
	closed("GET /api/compare/{a}/{b}", s.compare)
	closed("GET /api/names", s.getNames)
	closed("PUT /api/names", s.putNames)
	return mux, nil
}

func kind(name string) string {
	switch path.Ext(name) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8" // Windows may have another idea in its registry
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".woff2":
		return "font/woff2"
	case ".txt":
		return "text/plain; charset=utf-8"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

func pack(b []byte, level int) []byte {
	var buf bytes.Buffer
	z, _ := gzip.NewWriterLevel(&buf, level)
	z.Write(b)
	z.Close()
	return buf.Bytes()
}

// problem is an error with a status and words for the person.
type problem struct {
	code int
	text string
}

func (p problem) Error() string { return p.text }

func bad(format string, a ...any) error {
	return problem{http.StatusBadRequest, fmt.Sprintf(format, a...)}
}

// wrap adds headers, the sign-in check and one way to report errors.
func (s *Server) wrap(h func(http.ResponseWriter, *http.Request) error, private bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc, now := http.NewResponseController(w), time.Now()
		rc.SetReadDeadline(now.Add(askWithin))
		rc.SetWriteDeadline(now.Add(replyWithin))
		hd := w.Header()
		hd.Set("Content-Security-Policy", policy)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		defer func() {
			if x := recover(); x != nil {
				if x == http.ErrAbortHandler {
					panic(x)
				}
				log.Printf("%s %s: %v\n%s", r.Method, r.URL.Path, x, debug.Stack())
				fail(w, problem{http.StatusInternalServerError, "something went wrong on the server; its log has the details"})
			}
		}()
		if s.LocalOnly && !localName(r.Host) { // another site must not reach us under its own name
			fail(w, problem{http.StatusMisdirectedRequest, "this server only answers to localhost"})
			return
		}
		api := strings.HasPrefix(r.URL.Path, "/api/")
		if api {
			hd.Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet && !sameOrigin(r) {
				fail(w, problem{http.StatusForbidden, "this request came from another site"})
				return
			}
		}
		if private && !s.Auth.signedIn(r) {
			fail(w, problem{http.StatusUnauthorized, "sign in first"})
			return
		}
		if err := h(w, r); err != nil {
			fail(w, err)
		}
	})
}

func localName(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// sameOrigin rejects requests that another page makes in the user's browser.
// Programs like curl send neither header.
func sameOrigin(r *http.Request) bool {
	if v := r.Header.Get("Sec-Fetch-Site"); v != "" && v != "same-origin" && v != "none" {
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

func fail(w http.ResponseWriter, err error) {
	code, text := http.StatusInternalServerError, err.Error()
	var p problem
	var big *http.MaxBytesError
	switch {
	case errors.As(err, &p):
		code = p.code
	case errors.Is(err, store.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, store.ErrTooBig), errors.As(err, &big):
		code = http.StatusRequestEntityTooLarge
	}
	if code == http.StatusInternalServerError {
		log.Print(text)
	}
	w.Header().Del("Content-Disposition")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": sentence(text)})
}

func sentence(t string) string {
	if t == "" {
		return t
	}
	t = strings.ToUpper(t[:1]) + t[1:]
	if !strings.HasSuffix(t, ".") {
		t += "."
	}
	return t
}

func send(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Add("Vary", "Accept-Encoding")
	if len(b) > 2000 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		b = pack(b, gzip.BestSpeed)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
	return nil
}

func read(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := d.Decode(v); err != nil {
		return bad("the request could not be read: %v", err)
	}
	return nil
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) error {
	name := r.URL.Path
	if name == "/" {
		name = "/index.html"
	}
	a := s.files[name]
	if a == nil {
		http.Error(w, "There is no such page.", http.StatusNotFound)
		return nil
	}
	h := w.Header()
	h.Set("Content-Type", a.mime)
	h.Set("ETag", a.tag)
	h.Set("Cache-Control", "no-cache") // always ask, the tag answers quickly
	if r.Header.Get("If-None-Match") == a.tag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	h.Add("Vary", "Accept-Encoding")
	body := a.body
	if a.packed != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		body = a.packed
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.Write(body)
	return nil
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	if !s.Auth.signedIn(r) {
		return send(w, r, map[string]any{"in": false, "version": s.Version})
	}
	out := map[string]any{"in": true, "version": s.Version, "password": !s.Auth.Off, "maxUpload": s.MaxUpload, "keepDays": s.KeepDays}
	if !s.Auth.Off {
		out["token"] = s.Auth.UploadToken()
	}
	return send(w, r, out)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	ip := clientIP(r)
	if d := s.Auth.locked(ip); d > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
		return problem{http.StatusTooManyRequests, fmt.Sprintf("too many wrong passwords; try again in %d seconds", int(d.Seconds())+1)}
	}
	var in struct{ Password string }
	if err := read(w, r, &in, 8<<10); err != nil {
		return err
	}
	id, ok := s.Auth.check(in.Password, ip)
	if !ok {
		log.Printf("failed login from %s", ip) // fail2ban can read this line
		return problem{http.StatusForbidden, "this password is wrong"}
	}
	log.Printf("login from %s", ip)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")})
	return send(w, r, map[string]bool{"in": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	s.Auth.signOut(r)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return send(w, r, map[string]bool{"in": false})
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) error {
	return send(w, r, s.Store.List())
}

func (s *Server) capture(w http.ResponseWriter, r *http.Request) error {
	in, err := s.Store.Get(r.PathValue("id"))
	if err != nil {
		return err
	}
	return send(w, r, in)
}

func (s *Server) change(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name *string
		Keep *bool
	}
	if err := read(w, r, &in, 8<<10); err != nil {
		return err
	}
	out, err := s.Store.Change(r.PathValue("id"), in.Name, in.Keep)
	if err != nil {
		return err
	}
	return send(w, r, out)
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.Delete(r.PathValue("id")); err != nil {
		return err
	}
	return send(w, r, map[string]bool{"deleted": true})
}

func (s *Server) getNames(w http.ResponseWriter, r *http.Request) error {
	return send(w, r, map[string]string{"text": s.Store.Names()})
}

func (s *Server) putNames(w http.ResponseWriter, r *http.Request) error {
	var in struct{ Text string }
	if err := read(w, r, &in, 2<<20); err != nil {
		return err
	}
	if err := s.Store.SetNames(in.Text); err != nil {
		return bad("%v", err)
	}
	return send(w, r, map[string]bool{"saved": true})
}

// asked is the question in the address: which capture, which filter.
type asked struct {
	set    *query.Set
	info   store.Info
	filter *query.Filter
	mode   string
}

func (s *Server) ask(r *http.Request) (*asked, error) {
	set, info, err := s.Store.Load(r.PathValue("id"))
	if err != nil {
		if info.ID != "" {
			return nil, problem{http.StatusConflict, err.Error()}
		}
		return nil, err
	}
	v := r.URL.Query()
	rg := query.Range{From: uint32(number(v, "from", 0)), To: uint32(number(v, "to", 0))}
	if rg.To > set.Slices || rg.From >= rg.To {
		rg = query.Range{}
	}
	f, err := set.Parse(v.Get("q"), rg)
	if err != nil {
		return nil, bad("%v", err)
	}
	mode := v.Get("mode")
	if mode != query.Networks && mode != query.Single {
		mode = query.Auto
	}
	return &asked{set, info, f, mode}, nil
}

func number(v url.Values, key string, def int) int {
	n, err := strconv.Atoi(v.Get(key))
	if err != nil || n < 0 {
		return def
	}
	return n
}

func (s *Server) graph(w http.ResponseWriter, r *http.Request) error {
	if in, err := s.Store.Get(r.PathValue("id")); err == nil && in.State != store.Ready {
		w.WriteHeader(http.StatusAccepted) // come back when the analysis is done
		return json.NewEncoder(w).Encode(map[string]string{"wait": in.State})
	}
	a, err := s.ask(r)
	if err != nil {
		return err
	}
	v := r.URL.Query()
	fit := func(key string, def int) int { return min(max(number(v, key, def), 3), 400) }
	g := a.set.Graph(a.filter, query.Limits{Src: fit("src", 14), Ports: fit("ports", 16), Dst: fit("dst", 14), Mode: a.mode, Once: v.Get("once") == "1"})
	m := &a.set.Meta
	return send(w, r, map[string]any{"graph": g, "capture": map[string]any{
		"id": a.info.ID, "name": a.info.Name, "size": a.info.Size, "original": a.info.Original, "packets": m.Packets, "bytes": m.Bytes, "conns": m.Conns,
		"hosts": a.info.Hosts, "paths": a.info.Paths, "first": m.First / 1e6, "last": m.Last / 1e6, "on": m.CapturedOn, "notes": a.info.Notes, "nonIP": a.info.NonIP,
		"t0": float64(a.set.T0) / 1e6, "width": float64(a.set.Width) / 1e6, "slices": a.set.Slices, "findings": a.info.Findings, "alerts": a.info.Alerts}})
}

// every lists each address by itself, for the picture that draws them all.
func (s *Server) every(w http.ResponseWriter, r *http.Request) error {
	a, err := s.ask(r)
	if err != nil {
		return err
	}
	v := r.URL.Query()
	return send(w, r, a.set.Every(a.filter, min(max(number(v, "limit", 10000), 1), 20000), min(max(number(v, "ports", 14), 3), 40)))
}

func (s *Server) rows(w http.ResponseWriter, r *http.Request) error {
	a, err := s.ask(r)
	if err != nil {
		return err
	}
	v := r.URL.Query()
	rows, sum := a.set.Rows(a.filter, a.mode, query.Order{Key: v.Get("sort"), Desc: v.Get("desc") == "1"}, v.Get("closed") == "1")
	from := min(number(v, "offset", 0), len(rows))
	to := min(from+min(max(number(v, "limit", 200), 1), 2000), len(rows))
	page := rows[from:to]
	if page == nil {
		page = []query.Row{}
	}
	return send(w, r, map[string]any{"rows": page, "offset": from, "sum": sum})
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) error {
	a, err := s.ask(r)
	if err != nil {
		return err
	}
	list, total := a.set.Connections(a.filter, min(max(number(r.URL.Query(), "limit", 200), 1), 2000))
	if list == nil {
		list = []query.ConnRow{}
	}
	return send(w, r, map[string]any{"conns": list, "total": total, "complete": !a.set.Meta.ConnsCut})
}

func (s *Server) suggest(w http.ResponseWriter, r *http.Request) error {
	set, _, err := s.Store.Load(r.PathValue("id"))
	if err != nil {
		return err
	}
	return send(w, r, set.Suggest(r.URL.Query().Get("text"), 8))
}

type finding struct {
	Kind  string   `json:"kind"`
	Level string   `json:"level"`
	Title string   `json:"title"`
	Text  string   `json:"text"`
	Query string   `json:"q"`
	First int64    `json:"first"`
	Last  int64    `json:"last"`
	Marks []uint32 `json:"marks"`
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) error {
	set, _, err := s.Store.Load(r.PathValue("id"))
	if err != nil {
		return err
	}
	out := make([]finding, 0, len(set.Findings))
	for _, f := range set.Findings {
		level := [...]string{"notice", "warning", "alert"}[f.Severity]
		out = append(out, finding{f.Kind, level, f.Title, f.Text, f.Query, f.First / 1e6, f.Last / 1e6, f.Marks})
	}
	return send(w, r, out)
}

func (s *Server) compare(w http.ResponseWriter, r *http.Request) error {
	v := r.URL.Query()
	mode := v.Get("mode")
	if mode != query.Networks {
		mode = query.Single
	}
	var lists [2][]query.Row
	var info [2]store.Info
	for i, key := range []string{"a", "b"} {
		set, in, err := s.Store.Load(r.PathValue(key))
		if err != nil {
			return err
		}
		f, err := set.Parse(v.Get("q"), query.Range{})
		if err != nil {
			return bad("%v", err)
		}
		lists[i], _ = set.Rows(f, mode, query.Order{Key: "bytes", Desc: true}, false)
		info[i] = in
	}
	diff, sum := query.Compare(lists[0], lists[1])
	only := v.Get("only")
	if only != "" {
		kept := diff[:0]
		for _, d := range diff {
			if d.Change == only {
				kept = append(kept, d)
			}
		}
		diff = kept
	}
	from := min(number(v, "offset", 0), len(diff))
	to := min(from+min(max(number(v, "limit", 200), 1), 2000), len(diff))
	return send(w, r, map[string]any{"rows": diff[from:to], "total": len(diff), "offset": from, "sum": sum, "before": info[0], "after": info[1]})
}
