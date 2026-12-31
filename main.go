// nakadi reads tcpdump captures and shows who connects to whom, on which port.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // time zones for exports, also where the system has none

	"nakadi/internal/engine"
	"nakadi/internal/export"
	"nakadi/internal/query"
	"nakadi/internal/store"
	"nakadi/internal/web"
)

//go:embed web
var pages embed.FS

var version = "1.1.0"

const usage = `nakadi shows who connects to whom in a tcpdump capture.

  nakadi [flags]                 start the web interface
  nakadi report [flags] FILE...  print the list without a browser, "-" reads stdin
  nakadi passwd [flags]          set a new password
  nakadi version

Flags of the web interface:
`

func main() {
	log.SetFlags(log.LstdFlags)
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50) // a little slower, and a third less memory
	}
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "", "serve":
		err = serve(args)
	case "report":
		err = report(args)
	case "passwd":
		err = passwd(args)
	case "version":
		fmt.Println("nakadi", version)
	default:
		err = fmt.Errorf("there is no command %q; try nakadi -h", cmd)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "nakadi:", err)
		os.Exit(1)
	}
}

type options struct {
	config, listen, data, maxUpload, cert, key string
	keep                                       float64
	keepFiles, noLogin, open                   bool
}

func flags(name string, o *options) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.StringVar(&o.config, "config", "", "read settings from this `file`, one \"name = value\" per line, with the names below")
	f.StringVar(&o.listen, "listen", "127.0.0.1:8090", "`address` to listen on; 0.0.0.0:8090 opens it to the network")
	f.StringVar(&o.data, "data", "nakadi-data", "`directory` for captures and settings")
	f.Float64Var(&o.keep, "keep", 7, "delete captures after so many `days`; 0 keeps them")
	f.BoolVar(&o.keepFiles, "keep-files", true, "keep the uploaded files too; needed to export packets")
	f.StringVar(&o.maxUpload, "max-upload", "4GB", "largest upload, a `size` like 500MB or 4GB; 0 for no limit")
	f.StringVar(&o.cert, "cert", "", "TLS certificate `file`, turns on HTTPS together with -key")
	f.StringVar(&o.key, "key", "", "TLS key `file`")
	f.BoolVar(&o.noLogin, "no-login", false, "no password; only allowed while listening on this computer alone")
	f.BoolVar(&o.open, "open", false, "open the page in the browser")
	f.Usage = func() {
		fmt.Fprint(f.Output(), usage)
		f.PrintDefaults()
	}
	return f
}

// load reads the config file; flags on the command line win.
func load(f *flag.FlagSet, o *options, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("%q was not expected here; try nakadi -h", f.Arg(0))
	}
	if o.config == "" {
		return nil
	}
	set := map[string]bool{}
	f.Visit(func(x *flag.Flag) { set[x.Name] = true })
	b, err := os.ReadFile(o.config)
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
		if !ok || f.Lookup(k) == nil || k == "config" {
			return fmt.Errorf("%s, line %d: %q is not a setting", o.config, i+1, line)
		}
		if set[k] {
			continue
		}
		if err := f.Set(k, v); err != nil {
			return fmt.Errorf("%s, line %d: %v", o.config, i+1, err)
		}
	}
	return nil
}

func size(s string) (int64, error) {
	t := strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	mul := int64(1)
	for _, u := range []struct {
		n string
		m int64
	}{{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"T", 1e12}, {"G", 1e9}, {"M", 1e6}, {"K", 1e3}, {"B", 1}} {
		if v, ok := strings.CutSuffix(t, u.n); ok {
			t, mul = v, u.m
			break
		}
	}
	n, err := strconv.ParseFloat(t, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q is not a size; write 500MB or 4GB", s)
	}
	return int64(n * float64(mul)), nil
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func serve(args []string) error {
	var o options
	if err := load(flags("nakadi", &o), &o, args); err != nil {
		return err
	}
	limit, err := size(o.maxUpload)
	if err != nil {
		return err
	}
	local := loopback(o.listen)
	if o.noLogin && !local {
		return errors.New("-no-login needs an address like 127.0.0.1:8090, otherwise everybody on the network could read your captures")
	}
	if (o.cert == "") != (o.key == "") {
		return errors.New("-cert and -key belong together")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(ctx, o.data, time.Duration(o.keep*24*float64(time.Hour)), o.keepFiles)
	if err != nil {
		return err
	}
	auth, first, err := web.OpenAuth(o.data)
	if err != nil {
		return err
	}
	auth.Off = o.noLogin
	s := &web.Server{Store: st, Auth: auth, MaxUpload: limit, KeepDays: o.keep, Version: version, LocalOnly: o.noLogin}
	files, err := fs.Sub(pages, "web")
	if err != nil {
		return err
	}
	h, err := s.Handler(files)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	scheme := "http"
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ErrorLog: log.New(quiet{}, "", 0)}
	if o.cert != "" {
		scheme = "https"
		pair, err := tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return err
		}
		srv.TLSConfig.Certificates = []tls.Certificate{pair}
	}
	addr := l.Addr().String()
	if host, port, _ := net.SplitHostPort(addr); host == "::" || host == "0.0.0.0" {
		addr = "localhost:" + port
		if name, err := os.Hostname(); err == nil {
			addr = name + ":" + port
		}
	}
	page := scheme + "://" + addr
	log.Printf("nakadi %s is ready: %s", version, page)
	if first != "" && !o.noLogin {
		log.Printf("the password is %s (shown only this once; \"nakadi passwd\" sets your own)", first)
	}
	if !local && scheme == "http" {
		log.Printf("the page is sent without encryption; use -cert and -key, or put it behind a web server with HTTPS")
	}
	if o.open {
		go browse(page)
	}
	fail := make(chan error, 1)
	go func() {
		if scheme == "https" {
			fail <- srv.ServeTLS(l, "", "")
		} else {
			fail <- srv.Serve(l)
		}
	}()
	select {
	case err := <-fail:
		return err
	case <-ctx.Done():
	}
	log.Print("stopping")
	end, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(end)
	return nil
}

// quiet drops the noise of port scanners and broken handshakes.
type quiet struct{}

func (quiet) Write(b []byte) (int, error) {
	if s := string(b); !strings.Contains(s, "TLS handshake error") {
		log.Print(strings.TrimSpace(s))
	}
	return len(b), nil
}

func browse(url string) {
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		exec.Command("open", url).Start()
	default:
		exec.Command("xdg-open", url).Start()
	}
}

func passwd(args []string) error {
	var o options
	if err := load(flags("nakadi passwd", &o), &o, args); err != nil {
		return err
	}
	if err := os.MkdirAll(o.data, 0o700); err != nil {
		return err
	}
	auth, _, err := web.OpenAuth(o.data)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, "New password (it is visible while you type): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return errors.New("no password was given")
	}
	if err := auth.SetPassword(strings.TrimRight(line, "\r\n")); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Saved. Everybody has to sign in again with the next login.")
	return nil
}

func report(args []string) error {
	f := flag.NewFlagSet("nakadi report", flag.ContinueOnError)
	q := f.String("q", "", "`filter`, for example \"dst:10.20.30.40 port:443\"")
	kind := f.String("f", "txt", "`format`: txt, csv, xlsx, json, html, iptables or nft")
	out := f.String("o", "", "write to this `file` instead of the screen")
	nets := f.Bool("net", false, "one line per network instead of one per address")
	closed := f.Bool("closed", false, "also list the ports that never answered")
	names := f.String("names", "", "`file` with your own names, lines like \"10.20.4.0/24 Staff\"")
	f.Usage = func() {
		fmt.Fprint(f.Output(), "nakadi report [flags] FILE...  (\"-\" reads stdin, several files are read as one capture)\n\n")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	x, ok := export.Formats[*kind]
	if !ok {
		return fmt.Errorf("there is no format %q", *kind)
	}
	if f.NArg() == 0 {
		return errors.New("name a capture file, or - for stdin")
	}
	text := ""
	if *names != "" {
		b, err := os.ReadFile(*names)
		if err != nil {
			return err
		}
		text = string(b)
	}
	n, err := query.ParseNames(text)
	if err != nil {
		return err
	}
	e := engine.New(engine.Options{})
	for _, name := range f.Args() {
		var r io.ReadCloser = os.Stdin
		if name != "-" {
			if r, err = os.Open(name); err != nil {
				return err
			}
		}
		err := e.Read(r)
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	set := query.NewSet(e.Finish(), n)
	filter, err := set.Parse(*q, query.Range{})
	if err != nil {
		return err
	}
	mode := query.Single
	if *nets {
		mode = query.Networks
	}
	list := mode
	if *kind == "iptables" || *kind == "nft" {
		list = query.Single
	}
	rows, sum := set.Rows(filter, list, query.Order{Key: "port"}, *closed)
	title := f.Arg(0)
	if f.NArg() > 1 {
		title += fmt.Sprintf(" and %d more", f.NArg()-1)
	}
	j := &export.Job{Set: set, Filter: filter, Rows: rows, Sum: sum, Capture: title, Mode: mode, Zone: time.Local}
	if *out == "" {
		w := bufio.NewWriter(os.Stdout)
		defer w.Flush()
		return x.Write(w, j)
	}
	file, err := os.Create(*out)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(file)
	if err := x.Write(w, j); err != nil {
		file.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
