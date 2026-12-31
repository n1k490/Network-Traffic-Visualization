package export_test

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"nakadi/internal/engine"
	"nakadi/internal/export"
	"nakadi/internal/pcap"
	"nakadi/internal/query"
	"nakadi/internal/testcap"
)

const srv = "10.20.30.40"

func capture() *testcap.Cap {
	c := testcap.New()
	port := uint16(20000)
	for i := 1; i <= 50; i++ {
		port++
		c.Talk(fmt.Sprintf("172.16.%d.%d", i%3, i), port, srv, 443, []byte("hello"), []byte("world"))
	}
	c.Talk("192.168.0.2", 50000, srv, 22, []byte("SSH-2.0-a\r\n"), []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	c.Talk("172.16.0.100", 50001, srv, 8080, []byte("GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n"))
	for i := 0; i < 30; i++ {
		port++
		c.Talk(fmt.Sprintf("%d.9.%d.7", 30+i, i), port, srv, 80, []byte("x"), []byte("y"))
	}
	for p := uint16(1); p <= 200; p++ {
		c.Refused("192.168.0.77", 51000+p, srv, 9000+p)
	}
	port++
	c.Talk("192.168.0.77", port, srv, 22, []byte("SSH-2.0-a\r\n"), []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	c.Talk(srv, 52000, "10.20.1.30", 3306, []byte("x"), []byte("y"))
	return c
}

func job(t *testing.T, q, mode, names string) (*export.Job, *testcap.Cap) {
	t.Helper()
	c := capture()
	e := engine.New(engine.Options{})
	if err := e.Read(bytes.NewReader(c.Bytes())); err != nil {
		t.Fatal(err)
	}
	n, err := query.ParseNames(names)
	if err != nil {
		t.Fatal(err)
	}
	s := query.NewSet(e.Finish(), n)
	f, err := s.Parse(q, query.Range{})
	if err != nil {
		t.Fatal(err)
	}
	j := &export.Job{Set: s, Filter: f, Capture: "srv.pcap", Mode: mode, Zone: time.UTC}
	j.Rows, j.Sum = s.Rows(f, mode, query.Order{Key: "port"}, false)
	return j, c
}

func write(t *testing.T, format string, j *export.Job) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := export.Formats[format].Write(&b, j); err != nil {
		t.Fatal(format, err)
	}
	return b.Bytes()
}

func TestCSV(t *testing.T) {
	j, _ := job(t, "dst:"+srv, query.Single, "192.168.0.2 +cmd|calc")
	r, err := csv.NewReader(bytes.NewReader(write(t, "csv", j))).ReadAll()
	if err != nil || len(r) != len(j.Rows)+1 {
		t.Fatal(len(r), err)
	}
	if r[1][0] != "192.168.0.2" || r[1][5] != "22" {
		t.Errorf("%v", r[1])
	}
	if r[1][1] != "'+cmd|calc" { // a spreadsheet must not run it
		t.Errorf("name came out as %q", r[1][1])
	}
}

func TestWorkbook(t *testing.T) {
	j, _ := job(t, "dst:"+srv, query.Single, "192.168.0.2 Nika & Co <x>")
	b := write(t, "xlsx", j)
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	sheets := 0
	for _, f := range z.File {
		r, _ := f.Open()
		d := xml.NewDecoder(r)
		rows := 0
		for {
			tok, err := d.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", f.Name, err)
			}
			if s, ok := tok.(xml.StartElement); ok && s.Name.Local == "row" {
				rows++
			}
		}
		r.Close()
		if strings.HasPrefix(f.Name, "xl/worksheets/") {
			sheets++
			if f.Name == "xl/worksheets/sheet2.xml" && rows != len(j.Rows)+1 {
				t.Errorf("the full list has %d rows, want %d", rows, len(j.Rows)+1)
			}
		}
	}
	if sheets != 2+4 { // summary, all, and one for each open port
		t.Errorf("%d sheets", sheets)
	}
}

func TestTextJSONAndReport(t *testing.T) {
	j, _ := job(t, "dst:"+srv, query.Single, "192.168.0.2 <script>alert(1)</script>")
	txt := string(write(t, "txt", j))
	if !strings.Contains(txt, "172.16.0.100    -> 10.20.30.40 8080/tcp") || !strings.Contains(txt, "200 paths to ports that never answered are not listed") {
		t.Error(txt[:600])
	}
	var x struct {
		Filter string
		Rows   []map[string]any
	}
	if err := json.Unmarshal(write(t, "json", j), &x); err != nil || len(x.Rows) != len(j.Rows) || x.Filter != "dst:"+srv {
		t.Error(err, len(x.Rows))
	}
	j.Picture = []byte("\x89PNG\r\n\x1a\nxxxx")
	page := string(write(t, "html", j))
	if strings.Contains(page, "<script>") || !strings.Contains(page, "&lt;script&gt;") {
		t.Error("a name went into the page as markup")
	}
	if !strings.Contains(page, `src="data:image/png;base64,`) {
		t.Error("the picture is missing")
	}
}

func TestRules(t *testing.T) {
	j, _ := job(t, "dst:"+srv, query.Single, "192.168.0.2 web\u2028 ; rm -rf /")
	sh := string(write(t, "iptables", j))
	for _, want := range []string{
		"iptables -A INPUT -p tcp -s 192.168.0.2 --dport 22 ", "left out: 192.168.0.77 (port scan)", "-p tcp -s 172.16.0.100 --dport 8080 ",
		"used from 30 internet addresses, so it is open to all\niptables -A INPUT -p tcp --dport 80 ", "\n# iptables -A INPUT -j DROP\n",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("missing %q in\n%s", want, sh)
		}
	}
	for _, l := range strings.Split(sh, "\n") {
		if l != "" && l[0] != '#' && !strings.HasPrefix(l, "iptables -A INPUT ") {
			t.Errorf("a line that is neither a rule nor a comment: %q", l)
		}
		if i := strings.IndexAny(l, ";|&$`"); i >= 0 && !strings.Contains(l[:i], "#") {
			t.Errorf("a name got into a command: %q", l)
		}
	}
	if strings.Count(sh, "--dport 443") > 32 {
		t.Error("fifty clients did not become networks")
	}
	nft := string(write(t, "nft", j))
	if !strings.Contains(nft, "tcp dport 22 ct state new accept") || strings.Contains(nft, "192.168.0.77 }") {
		t.Error(nft)
	}
}

func TestPackets(t *testing.T) {
	j, c := job(t, "dst:"+srv+" port:443", query.Single, "")
	full := c.Bytes()
	var b bytes.Buffer
	open := func(int) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(full)), nil }
	if err := export.PCAP(&b, j.Set, j.Filter, open, 1); err != nil {
		t.Fatal(err)
	}
	r, err := pcap.NewReader(&b)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		var p pcap.Packet
		if err := r.Next(&p); err != nil {
			break
		}
		n++
	}
	if n != 50*7 { // handshake 3, data 2, end 2
		t.Errorf("%d packets", n)
	}
}
