package engine_test

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"nakadi/internal/engine"
	"nakadi/internal/sniff"
	"nakadi/internal/testcap"
)

func run(t testing.TB, c *testcap.Cap, o engine.Options) *engine.Dataset {
	t.Helper()
	e := engine.New(o)
	if err := e.Read(bytes.NewReader(c.Bytes())); err != nil {
		t.Fatal(err)
	}
	return e.Finish()
}

func lines(d *engine.Dataset) map[string]*engine.Access {
	m := map[string]*engine.Access{}
	for i := range d.Access {
		a := &d.Access[i]
		m[fmt.Sprintf("%s>%s:%d/%s", d.Hosts[a.Src].String(), d.Hosts[a.Dst].String(), a.Port, sniff.ProtoName(a.Proto))] = a
	}
	return m
}

const srv = "10.20.30.40"

func TestWhoConnectsToWhom(t *testing.T) {
	c := testcap.New()
	c.Talk("192.168.0.2", 50000, srv, 443, []byte("abc"), bytes.Repeat([]byte("x"), 1000))
	c.Talk("192.168.0.2", 50001, srv, 443, []byte("abc"), []byte("x"))
	c.Talk("172.16.0.100", 50002, srv, 8080, []byte("GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"))
	c.Refused("192.168.0.2", 50003, srv, 3389)
	c.Silent("192.168.0.2", 50004, srv, 5432)
	c.Talk("2001:db8::5", 50005, "2001:db8::1", 22, []byte("SSH-2.0-x\r\n"), []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	m := lines(run(t, c, engine.Options{}))
	if len(m) != 5 {
		t.Fatalf("%d paths: %v", len(m), m)
	}
	web := m["192.168.0.2>10.20.30.40:443/tcp"]
	if web == nil || web.Conns != 2 || web.Open != 2 || web.Status() != engine.OK || web.App.Name() != "HTTPS" {
		t.Fatalf("%+v", web)
	}
	if web.Dn <= web.Up || web.PktsUp != 8 || web.PktsDn != 6 {
		t.Errorf("up %d dn %d packets %d/%d", web.Up, web.Dn, web.PktsUp, web.PktsDn)
	}
	app := m["172.16.0.100>10.20.30.40:8080/tcp"]
	if app == nil || app.App.Name() != "HTTP" || strings.Join(app.Names, ",") != "app.example.com" || app.Version != "nginx" {
		t.Errorf("%+v", app)
	}
	if a := m["192.168.0.2>10.20.30.40:3389/tcp"]; a == nil || a.Status() != engine.Refused {
		t.Errorf("refused: %+v", a)
	}
	if a := m["192.168.0.2>10.20.30.40:5432/tcp"]; a == nil || a.Status() != engine.Silent || a.Conns != 1 {
		t.Errorf("silent: %+v", a)
	}
	if a := m["2001:db8::5>2001:db8::1:22/tcp"]; a == nil || a.App.Name() != "SSH" {
		t.Errorf("ipv6: %+v", a)
	}
}

// A capture that starts in the middle has no SYN: the well-known port, or the
// port that several clients share, is the server.
func TestDirectionWithoutHandshake(t *testing.T) {
	c := testcap.New()
	c.Data("192.168.0.2", 50000, srv, 443, []byte("a"), []byte("b"))
	for i := 0; i < 5; i++ { // the answer comes first, on a port nobody knows
		cli := fmt.Sprintf("172.16.0.%d", i+1)
		c.IP(srv, cli, 6, testcap.Seg(48123, uint16(40000+i*7), 1, 1, testcap.ACK, []byte("data")))
		c.IP(cli, srv, 6, testcap.Seg(uint16(40000+i*7), 48123, 1, 5, testcap.ACK, nil))
	}
	m := lines(run(t, c, engine.Options{}))
	if a := m["192.168.0.2>10.20.30.40:443/tcp"]; a == nil || a.Flags&engine.Guessed == 0 {
		t.Errorf("%+v in %v", a, m)
	}
	for i := 1; i <= 5; i++ {
		if m[fmt.Sprintf("172.16.0.%d>10.20.30.40:48123/tcp", i)] == nil {
			t.Fatalf("shared port was not taken for the server: %v", m)
		}
	}
}

func TestUDPAndICMP(t *testing.T) {
	c := testcap.New()
	c.IP(srv, "10.20.1.5", 17, testcap.Datagram(41000, 53, []byte("question.....")))
	c.IP("10.20.1.5", srv, 17, testcap.Datagram(53, 41000, []byte("answer.......")))
	ask := testcap.IP("192.168.0.2", srv, 17, testcap.Datagram(5000, 161, []byte("xx")))
	c.Frame(1, testcap.Ether(ask))
	c.IP(srv, "192.168.0.2", 1, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, ask...))
	c.IP("192.168.0.2", srv, 1, []byte{8, 0, 0, 0, 0, 1, 0, 1})
	c.IP(srv, "192.168.0.2", 1, []byte{0, 0, 0, 0, 0, 1, 0, 1})
	m := lines(run(t, c, engine.Options{}))
	if a := m["10.20.30.40>10.20.1.5:53/udp"]; a == nil || a.Status() != engine.OK || a.App.Name() != "DNS" {
		t.Errorf("dns: %+v", a)
	}
	if a := m["192.168.0.2>10.20.30.40:161/udp"]; a == nil || a.Status() != engine.Refused {
		t.Errorf("port unreachable: %+v", a)
	}
	if a := m["192.168.0.2>10.20.30.40:0/icmp"]; a == nil || a.Status() != engine.OK || a.PktsUp != 1 || a.PktsDn != 1 {
		t.Errorf("ping: %+v in %v", a, m)
	}
	if len(m) != 3 {
		t.Errorf("%d paths", len(m))
	}
}

// Totals must not depend on limits, however many addresses a flood brings.
func TestFloodKeepsTotalsAndLimits(t *testing.T) {
	c := testcap.New()
	const n = 6000
	for i := 0; i < n; i++ {
		c.IP(fmt.Sprintf("%d.%d.%d.%d", 20+i%7, i%251, i/251, 1+i%200), srv, 6, testcap.Seg(uint16(1024+i), 443, 1, 0, testcap.SYN, nil))
	}
	d := run(t, c, engine.Options{MaxAccess: 1000, MaxConns: 500})
	var conns, pkts uint64
	for i := range d.Access {
		conns += uint64(d.Access[i].Conns)
		pkts += d.Access[i].PktsUp + d.Access[i].PktsDn
	}
	if conns != n || pkts != n || d.Meta.Packets != n {
		t.Errorf("%d connections, %d packets, want %d", conns, pkts, n)
	}
	if len(d.Access) > 3500 || !d.Meta.Folded {
		t.Errorf("%d paths, folded %v", len(d.Access), d.Meta.Folded)
	}
	if len(d.Conns) > 500 || !d.Meta.ConnsCut {
		t.Errorf("%d single connections kept, cut %v", len(d.Conns), d.Meta.ConnsCut)
	}
	for i := range d.Access {
		if int(d.Access[i].Src) >= len(d.Hosts) || int(d.Access[i].Dst) >= len(d.Hosts) {
			t.Fatal("a path points outside the host table")
		}
	}
}

// Random everything is the worst case for memory: paths have to stay few.
func TestWorstCaseIsBounded(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	ip := func() string { return fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(220), r.Intn(256), r.Intn(256), r.Intn(256)) }
	c := testcap.New()
	const n = 150000
	for i := 0; i < n; i++ {
		c.IP(ip(), ip(), 17, testcap.Datagram(uint16(r.Intn(65536)), uint16(r.Intn(65536)), nil))
	}
	d := run(t, c, engine.Options{MaxAccess: 1000})
	if len(d.Access) > 2000+3*65536 || len(d.Access) > n*2/3 {
		t.Errorf("%d paths", len(d.Access))
	}
	var pkts uint64
	for i := range d.Access {
		pkts += d.Access[i].PktsUp + d.Access[i].PktsDn
	}
	if pkts != n {
		t.Errorf("%d packets of %d", pkts, n)
	}
}

func TestSlicesAddUp(t *testing.T) {
	c := testcap.New()
	for i := 0; i < 300; i++ {
		c.Talk("192.168.0.2", uint16(20000+i), srv, 443, []byte("abc"), []byte("def"))
		c.Wait(time.Duration(i) * 97 * time.Millisecond)
	}
	d := run(t, c, engine.Options{})
	if d.Slices == 0 || d.Slices > 1024 {
		t.Fatalf("%d slices", d.Slices)
	}
	for i := range d.Access {
		a := &d.Access[i]
		var up, dn, pk, cn uint64
		for _, b := range a.Series {
			if b.I >= d.Slices {
				t.Fatalf("slice %d of %d", b.I, d.Slices)
			}
			up, dn, pk, cn = up+b.Up, dn+b.Dn, pk+uint64(b.Pkts), cn+uint64(b.Conns)
		}
		if up != a.Up || dn != a.Dn || pk != a.PktsUp+a.PktsDn || cn != uint64(a.Conns) {
			t.Errorf("series %d/%d/%d/%d, path %d/%d/%d/%d", up, dn, pk, cn, a.Up, a.Dn, a.PktsUp+a.PktsDn, a.Conns)
		}
	}
}

func TestFindings(t *testing.T) {
	c := testcap.New()
	for p := uint16(1); p <= 300; p++ {
		c.Refused("192.168.0.77", 50000+p, srv, p)
	}
	for i := 0; i < 12; i++ {
		c.Talk("192.168.0.2", uint16(50000+i), srv, 8080, []byte("GET / HTTP/1.1\r\nAuthorization: Basic dTpw\r\n\r\n"), []byte("HTTP/1.1 401 x\r\n\r\n"))
	}
	d := run(t, c, engine.Options{})
	got := map[string]engine.Finding{}
	for _, f := range d.Findings {
		got[f.Kind] = f
		if f.Title == "" || f.Text == "" || f.Query == "" {
			t.Errorf("%+v says too little", f)
		}
	}
	if f, ok := got["scan"]; !ok || !strings.Contains(f.Text, "192.168.0.77") || f.Severity != engine.Alert {
		t.Errorf("no scan in %v", d.Findings)
	}
	clear := false
	for _, f := range d.Findings {
		clear = clear || strings.Contains(f.Text, "8080")
	}
	if !clear {
		t.Errorf("nothing about the password on 8080: %v", d.Findings)
	}
}

func TestStop(t *testing.T) {
	c := testcap.New()
	for i := 0; i < 70000; i++ {
		c.IP("192.168.0.2", srv, 17, testcap.Datagram(5000, 514, nil))
	}
	e := engine.New(engine.Options{Progress: func(uint64) bool { return false }})
	if err := e.Read(bytes.NewReader(c.Bytes())); err != engine.ErrStopped {
		t.Fatal(err)
	}
}
