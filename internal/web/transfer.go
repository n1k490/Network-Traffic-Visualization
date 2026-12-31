package web

import (
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"nakadi/internal/export"
	"nakadi/internal/query"
	"nakadi/internal/store"
)

// A capture may arrive while tcpdump is still writing it, so a quiet
// connection is not cut early.
const quietFor = 15 * time.Minute

type patient struct {
	io.Reader
	rc *http.ResponseController
	at time.Time
}

func (p *patient) Read(b []byte) (int, error) {
	if now := time.Now(); now.Sub(p.at) > time.Second {
		p.at = now
		p.rc.SetReadDeadline(now.Add(quietFor))
		p.rc.SetWriteDeadline(now.Add(quietFor + replyWithin)) // the answer comes after the last byte
	}
	return p.Reader.Read(b)
}

// steady gives every piece of a download its own time to leave. Between the
// pieces there is no limit: a rare packet in a large capture takes a while to find.
type steady struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func download(w http.ResponseWriter) *steady {
	s := &steady{w, http.NewResponseController(w)}
	s.rc.SetWriteDeadline(time.Time{})
	return s
}

func (s *steady) Write(b []byte) (int, error) {
	s.rc.SetWriteDeadline(time.Now().Add(replyWithin))
	n, err := s.ResponseWriter.Write(b)
	s.rc.SetWriteDeadline(time.Time{})
	return n, err
}

// end limits what the server still has to send after the last piece.
func (s *steady) end() { s.rc.SetWriteDeadline(time.Now().Add(replyWithin)) }

// upload takes one or more files from the page. Several files together are one
// capture, like the pieces that tcpdump -C writes.
func (s *Server) upload(w http.ResponseWriter, r *http.Request) error {
	rc := http.NewResponseController(w)
	r.Body = struct {
		io.Reader
		io.Closer
	}{&patient{Reader: r.Body, rc: rc}, r.Body}
	mr, err := r.MultipartReader()
	if err != nil {
		return bad("send the capture as a form with a file")
	}
	u, err := s.Store.NewUpload(s.MaxUpload)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			u.Abort()
		}
	}()
	name := ""
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return bad("the upload was cut off")
		}
		if p.FileName() == "" {
			if p.FormName() == "name" {
				b, _ := io.ReadAll(io.LimitReader(p, 500))
				name = string(b)
			}
			continue
		}
		if err := u.Add(p.FileName(), p); err != nil {
			return uploadError(err)
		}
	}
	in, err := u.Done(name)
	if err != nil {
		return bad("%v", err)
	}
	done = true
	log.Printf("%s uploaded by %s", in.Name, clientIP(r))
	return send(w, r, in)
}

func uploadError(err error) error {
	if errors.Is(err, store.ErrTooBig) {
		return err
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return bad("the upload was cut off")
	}
	return err
}

// putUpload takes a capture from curl -T, with the upload token.
func (s *Server) putUpload(w http.ResponseWriter, r *http.Request) error {
	if !s.Auth.Off && !s.Auth.signedIn(r) && !s.Auth.mayUpload(r) {
		if d := s.Auth.locked(clientIP(r)); d > 0 {
			return problem{http.StatusTooManyRequests, "too many wrong tokens; wait a little"}
		}
		if r.Header.Get("Authorization") != "" {
			s.Auth.miss(clientIP(r))
			log.Printf("failed login from %s", clientIP(r))
		}
		return problem{http.StatusUnauthorized, "the upload token is missing or wrong; the start page shows the command with the right one"}
	}
	u, err := s.Store.NewUpload(s.MaxUpload)
	if err != nil {
		return err
	}
	name := r.PathValue("name")
	if err := u.Add(name, &patient{Reader: r.Body, rc: http.NewResponseController(w)}); err != nil {
		u.Abort()
		return uploadError(err)
	}
	in, err := u.Done(name)
	if err != nil {
		u.Abort()
		return bad("%v", err)
	}
	log.Printf("%s uploaded by %s", in.Name, clientIP(r))
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return send(w, r, map[string]string{"id": in.ID, "name": in.Name, "open": scheme + "://" + r.Host + "/#/c/" + in.ID})
}

// export writes what the filter shows into a file.
func (s *Server) export(w http.ResponseWriter, r *http.Request) error {
	a, err := s.ask(r)
	if err != nil {
		return err
	}
	v := r.URL.Query()
	format := r.PathValue("format")
	head := func(ext, kind string) {
		name := fileName(a, ext)
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	if format == "pcap" {
		if !a.info.Original {
			return bad("the uploaded file was not kept, so there are no packets to export")
		}
		head("pcap", "application/vnd.tcpdump.pcap")
		if len(a.set.Meta.Links) > 1 {
			head("pcapng", "application/x-pcapng")
		}
		lw := &lazy{steady: download(w)}
		err := export.PCAP(lw, a.set, a.filter, func(i int) (io.ReadCloser, error) { return s.Store.OpenFile(a.info.ID, i) }, len(a.info.Files))
		return lw.done(err)
	}
	f, ok := export.Formats[format]
	if !ok {
		return problem{http.StatusNotFound, "there is no such export"}
	}
	zone, err := time.LoadLocation(v.Get("tz"))
	if err != nil || v.Get("tz") == "" {
		zone = time.Local
	}
	j := &export.Job{Set: a.set, Filter: a.filter, Capture: a.info.Name, Mode: a.mode, Zone: zone}
	mode := a.mode
	if mode != query.Networks || format == "iptables" || format == "nft" {
		mode = query.Single
	}
	sort := v.Get("sort")
	if sort == "" {
		sort = "port"
	}
	j.Rows, j.Sum = a.set.Rows(a.filter, mode, query.Order{Key: sort, Desc: v.Get("desc") == "1"}, v.Get("closed") == "1")
	if r.Method == http.MethodPost {
		b, err := io.ReadAll(&patient{Reader: http.MaxBytesReader(w, r.Body, 40<<20), rc: http.NewResponseController(w)})
		if err != nil {
			return bad("the picture is too large")
		}
		if len(b) > 0 {
			if len(b) < 8 || string(b[1:4]) != "PNG" {
				return bad("the picture has to be a PNG")
			}
			j.Picture = b
		}
	}
	head(f.Ext, f.Type)
	lw := &lazy{steady: download(w)}
	return lw.done(f.Write(lw, j))
}

// lazy remembers whether anything was sent: until then an error can still be
// reported properly, afterwards only by cutting the download.
type lazy struct {
	*steady
	sent bool
}

func (l *lazy) Write(b []byte) (int, error) {
	l.sent = l.sent || len(b) > 0
	return l.steady.Write(b)
}

func (l *lazy) done(err error) error {
	l.end()
	if err != nil && l.sent {
		log.Printf("export: %v", err)
		panic(http.ErrAbortHandler)
	}
	return err
}

// fileName says what is inside: capture, address and ports.
func fileName(a *asked, ext string) string {
	base := path.Base(a.info.Name)
	for _, e := range []string{".gz", ".bz2", ".pcap", ".pcapng", ".cap", ".dmp"} {
		if strings.HasSuffix(strings.ToLower(base), e) && len(base) > len(e) {
			base = base[:len(base)-len(e)]
		}
	}
	for _, t := range strings.Fields(a.filter.Text) {
		k, val, ok := strings.Cut(t, ":")
		if ok && len(val) < 60 {
			switch k {
			case "dst", "src", "host", "port", "app":
				base += "_" + val
			}
		}
	}
	if a.mode == query.Networks {
		base += "_networks"
	}
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r) {
			return r
		}
		if r > 0x7f {
			return r
		}
		return '-'
	}, base)
	if r := []rune(clean); len(r) > 120 {
		clean = string(r[:120])
	}
	return strings.Trim(clean, ".-") + "." + ext
}
