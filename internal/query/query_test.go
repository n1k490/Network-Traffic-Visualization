package query_test

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"

	"nakadi/internal/engine"
	"nakadi/internal/query"
	"nakadi/internal/testcap"
)

const srv = "10.20.30.40"

func set(t testing.TB, c *testcap.Cap, names string) *query.Set {
	t.Helper()
	e := engine.New(engine.Options{})
	if err := e.Read(bytes.NewReader(c.Bytes())); err != nil {
		t.Fatal(err)
	}
	n, err := query.ParseNames(names)
	if err != nil {
		t.Fatal(err)
	}
	return query.NewSet(e.Finish(), n)
}

// the example of a server with five ports, reached by single hosts and networks
func server() *testcap.Cap {
	c := testcap.New()
	port := uint16(20000)
	talk := func(cli string, p uint16) { port++; c.Talk(cli, port, srv, p, []byte("hello"), []byte("world!")) }
	talk("192.168.0.2", 443)
	talk("192.168.0.2", 22)
	talk("172.16.0.100", 8080)
	talk("10.20.4.21", 8443)
	for i := 1; i <= 120; i++ {
		talk(fmt.Sprintf("172.16.%d.%d", i%6, i), 443)
	}
	for i := 1; i <= 60; i++ {
		talk(fmt.Sprintf("%d.%d.7.9", 30+i, i), 80)
	}
	for p := uint16(5000); p < 5050; p++ {
		port++
		c.Refused("192.168.0.77", port, srv, p)
	}
	port++
	c.Talk(srv, port, "10.20.1.30", 3306, []byte("q"), []byte("r"))
	return c
}

func parse(t testing.TB, s *query.Set, q string) *query.Filter {
	t.Helper()
	f, err := s.Parse(q, query.Range{})
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return f
}

func TestFilter(t *testing.T) {
	s := set(t, server(), "10.20.4.0/24 Staff\n192.168.0.2 nika")
	for q, want := range map[string]int{
		"":                   185 + 50,
		"dst:10.20.30.40":    184 + 50,
		"to:10.20.30.40 443": 121,
		"port:22,8443":       2,
		"port:8000-9000":     2,
		"port:443/udp":       0,
		"src:172.16.0.0/16":  121,
		"src:172.16.0.0/16 -src:172.16.0.100 port:443": 120,
		"src:172.16.0.100":     1,
		"src:internet":         60,
		"src:private port:443": 121,
		"host:10.20.1.30":      1,
		"10.20.1.30":           1,
		"src:192.168.0.1-192.168.0.80 result:open": 2,
		"result:refused":   50,
		"-result:refused":  185,
		"app:mysql":        1,
		"src:Staff":        1,
		"name:nika":        2,
		"src:nika port:22": 1,
		"proto:udp":        0,
		"src:8.8.8.8":      0,
	} {
		rows, sum := s.Rows(parse(t, s, q), query.Single, query.Order{Key: "port"}, true)
		if len(rows) != want || sum.Rows != want {
			t.Errorf("%q: %d rows, want %d", q, len(rows), want)
		}
	}
	for _, q := range []string{"port:abc", "port:70000", "port:9-2", "result:maybe", "proto:xyz", "app:nothing", "src:"} {
		if _, err := s.Parse(q, query.Range{}); err == nil {
			t.Errorf("%q was accepted", q)
		}
	}
}

func TestDeadPortsAreHiddenButCounted(t *testing.T) {
	s := set(t, server(), "")
	rows, sum := s.Rows(parse(t, s, "dst:"+srv), query.Single, query.Order{Key: "port"}, false)
	if len(rows) != 184 || sum.Hidden != 50 {
		t.Errorf("%d rows, %d hidden", len(rows), sum.Hidden)
	}
	if rows, sum := s.Rows(parse(t, s, "port:5001"), query.Single, query.Order{}, false); len(rows) != 1 || sum.Hidden != 0 {
		t.Errorf("asked for by number: %d rows, %d hidden", len(rows), sum.Hidden)
	}
	last := -1
	for _, r := range rows {
		if int(r.Port) < last {
			t.Fatal("not sorted by port")
		}
		last = int(r.Port)
	}
}

func TestNetworksAddUp(t *testing.T) {
	s := set(t, server(), "10.20.4.0/24 Staff")
	for _, q := range []string{"", "dst:" + srv, "port:443", "src:internet"} {
		f := parse(t, s, q)
		one, a := s.Rows(f, query.Single, query.Order{}, true)
		net, b := s.Rows(f, query.Networks, query.Order{}, true)
		if a.Conns != b.Conns || a.Up != b.Up || a.Dn != b.Dn || a.Sources != b.Sources {
			t.Errorf("%q: %+v and %+v", q, a, b)
		}
		if q != "src:internet" && len(net) >= len(one) || len(net) > len(one) {
			t.Errorf("%q: %d networks for %d addresses", q, len(net), len(one))
		}
	}
	rows, _ := s.Rows(parse(t, s, "dst:"+srv+" port:443"), query.Networks, query.Order{}, false)
	found := false
	for _, r := range rows {
		if strings.HasPrefix(r.Src, "172.16.") && r.SrcHosts > 1 {
			found = true
		}
	}
	if !found {
		t.Errorf("the large network is not shown as one: %+v", rows)
	}
}

func TestPicture(t *testing.T) {
	s := set(t, server(), "")
	for _, q := range []string{"", "dst:" + srv, "src:172.16.0.0/16", "src:internet", "src:" + srv, "result:refused", "port:443"} {
		for _, lim := range []query.Limits{{Src: 5, Ports: 4, Dst: 4}, {Src: 12, Ports: 14, Dst: 12}, {Src: 16, Ports: 16, Dst: 16, Once: true}, {Src: 12, Ports: 9, Dst: 9, Mode: query.Networks}} {
			f := parse(t, s, q)
			g := s.Graph(f, lim)
			_, sum := s.Rows(f, query.Single, query.Order{}, true)
			if len(g.Src) > lim.Src || lim.Mode != query.Networks && (len(g.Ports) > lim.Ports || !lim.Once && len(g.Dst) > lim.Dst) {
				t.Errorf("%q %+v: %d sources, %d ports, %d destinations", q, lim, len(g.Src), len(g.Ports), len(g.Dst))
			}
			var conns, up uint64
			paths := 0
			for _, l := range g.Links {
				if l.S >= len(g.Src) || l.P >= len(g.Ports) || l.D >= len(g.Dst) {
					t.Fatalf("%q: a line leads nowhere: %+v", q, l)
				}
				if len(l.Act) != 120 {
					t.Fatalf("%d digits", len(l.Act))
				}
				conns += l.Conns
				up += l.Up
				paths += l.Paths
			}
			if conns != sum.Conns || up != sum.Up || paths != sum.Rows || g.Totals.Sources != sum.Sources {
				t.Errorf("%q %+v: picture has %d connections on %d paths, list has %d on %d", q, lim, conns, paths, sum.Conns, sum.Rows)
			}
			hosts := 0
			for _, n := range g.Src {
				hosts += n.Hosts
				if n.Kind != "rest" && n.Query == "" {
					t.Errorf("%q: %+v cannot be opened", q, n)
				}
			}
			if !lim.Once && hosts != sum.Sources {
				t.Errorf("%q %+v: marks hold %d sources, list has %d", q, lim, hosts, sum.Sources)
			}
		}
	}
	g := s.Graph(parse(t, s, "dst:"+srv), query.Limits{Src: 10, Ports: 10, Dst: 3})
	if g.Focus == nil || g.Focus.Dir != "in" || g.Focus.In != 184 || g.Focus.Out != 1 || len(g.Dst) != 1 {
		t.Errorf("%+v", g.Focus)
	}
	open := 0
	for _, p := range g.Facets {
		if p.Status == "open" {
			open++
		}
	}
	if open != 5 || g.Closed != 50 {
		t.Errorf("%d open ports, %d closed", open, g.Closed)
	}
}

// Clients from many networks: the large networks are named, not a few of their
// addresses. Servers keep their own marks.
func TestNetworksInsideNetworks(t *testing.T) {
	c := testcap.New()
	port := uint16(20000)
	for n := 0; n < 24; n++ {
		for h := 0; h < []int{30, 2, 1}[n%3]; h++ {
			port++
			c.Talk(fmt.Sprintf("10.%d.%d.%d", 50+n, n, h+5), port, srv, 443, []byte("hello"), []byte("world!"))
		}
	}
	s := set(t, c, "")
	for _, mode := range []string{query.Auto, query.Networks} {
		g := s.Graph(parse(t, s, "dst:"+srv), query.Limits{Src: 10, Ports: 10, Dst: 3, Mode: mode})
		large, rest := 0, 0
		for _, n := range g.Src {
			if n.Kind == "net" && n.Hosts == 30 && strings.HasSuffix(n.Addr, "/24") {
				large++
			}
			if n.Part {
				rest += n.Hosts
			}
		}
		if large != 8 || rest == 0 || len(g.Src) > 10 {
			t.Errorf("%s: %d of 8 large networks, %d addresses left: %+v", mode, large, rest, g.Src)
		}
	}

	c = testcap.New()
	for n := 0; n < 40; n++ {
		for h := 0; h < 4; h++ {
			port++
			c.Talk(fmt.Sprintf("10.%d.%d.%d", 50+n, n, h+5), port, srv, 443, []byte("hello"), []byte("world!"))
		}
	}
	s = set(t, c, "")
	whole := false
	for _, n := range s.Graph(parse(t, s, "dst:"+srv), query.Limits{Src: 30, Ports: 10, Dst: 3}).Src {
		if whole = whole || n.Addr == "10.0.0.0/8"; n.Kind == "net" && n.Hosts == 4 {
			t.Errorf("one of forty small networks has a mark: %+v", n)
		}
	}
	if !whole {
		t.Error("the network around the small ones is missing")
	}

	c = testcap.New()
	for n := 0; n < 30; n++ {
		for h := 0; h < 3; h++ {
			port++
			c.Talk("10.1.1.9", port, fmt.Sprintf("10.%d.0.%d", 50+n, h+5), 443, []byte("hello"), []byte("world!"))
		}
	}
	s = set(t, c, "")
	single := 0
	for _, n := range s.Graph(parse(t, s, ""), query.Limits{Src: 10, Ports: 10, Dst: 10}).Dst {
		if n.Kind == "host" {
			single++
		}
	}
	if single < 8 {
		t.Errorf("only %d servers have a mark of their own", single)
	}
}

// Ports that share a mark are counted for every destination by itself.
func TestFoldedPorts(t *testing.T) {
	c := testcap.New()
	port := uint16(20000)
	open := func(dst string, p uint16) {
		port++
		c.Talk("192.168.0.2", port, dst, p, []byte("hello"), []byte("world!"))
	}
	shut := func(dst string, p uint16) { port++; c.Refused("192.168.0.2", port, dst, p) }
	for p := uint16(1); p <= 20; p++ {
		open("10.0.0.1", 1000+p)
	}
	open("10.0.0.2", 1500)
	for p := uint16(1); p <= 30; p++ {
		shut("10.0.0.1", 3000+p)
	}
	for _, p := range []uint16{3001, 3002, 3003} {
		shut("10.0.0.2", p)
	}
	shut("10.0.0.3", 3001)
	s := set(t, c, "")
	g := s.Graph(parse(t, s, ""), query.Limits{Src: 9, Ports: 6, Dst: 9})
	open1, closed := 0, map[string]query.Folded{}
	for _, d := range g.Dst {
		for i, f := range d.Folded {
			switch g.Ports[i].Kind {
			case "closed":
				closed[d.Addr] = f
			case "more":
				open1 += f.Count
			default:
				t.Errorf("%s has %+v for a single port", d.Addr, f)
			}
		}
	}
	if closed["10.0.0.1"].Count != 30 || closed["10.0.0.2"].Count != 3 || closed["10.0.0.3"] != (query.Folded{Count: 1, Query: "3001/tcp"}) {
		t.Errorf("%+v", closed)
	}
	shown := 0
	for _, p := range g.Ports {
		if p.Kind == "port" {
			shown++
		}
	}
	if shown+open1 != 21 {
		t.Errorf("%d open ports shown and %d folded, want 21 together", shown, open1)
	}
}

// The picture with every address holds exactly what the list holds.
func TestEvery(t *testing.T) {
	c := server()
	port := uint16(40000)
	r := rand.New(rand.NewSource(3))
	for i := 0; i < 400; i++ {
		port++
		cli, dst := fmt.Sprintf("10.%d.%d.%d", 30+i%3, r.Intn(3), 1+r.Intn(60)), []string{srv, "10.20.1.30", "10.20.1.31"}[r.Intn(3)]
		if p := []uint16{22, 80, 443, 9000, 9001}[r.Intn(5)]; r.Intn(4) == 0 {
			c.Refused(cli, port, dst, p)
		} else {
			c.Talk(cli, port, dst, p, []byte("hello"), []byte("world!"))
		}
	}
	s := set(t, c, "10.30.0.0/16 Staff\n192.168.0.2 nika")
	type key struct{ host, ip string }
	for _, q := range []string{"", "dst:" + srv, "dst:" + srv + " port:443", "src:192.168.0.2", "src:" + srv, "port:22,80 result:open", "src:internet", "result:refused", "dst:10.20.1.30 port:9000"} {
		f := parse(t, s, q)
		rows, sum := s.Rows(f, query.Single, query.Order{}, true)
		want := map[key]uint64{}
		e := s.Every(f, 100000, 8)
		for _, x := range rows {
			if k := (key{x.Dst, x.Src}); e.Dir == "in" {
				want[k] += x.Conns
			} else {
				want[key{x.Src, x.Dst}] += x.Conns
			}
		}
		if out := strings.HasPrefix(q, "src:1"); out != (e.Dir == "out") {
			t.Errorf("%q: direction %s", q, e.Dir)
		}
		got, conns := 0, uint64(0)
		for _, m := range e.Parts {
			if m.Total != len(m.IPs) {
				t.Errorf("%q: %d of %d addresses", q, len(m.IPs), m.Total)
			}
			at, inNet := map[int]int{}, map[int]int{}
			for _, x := range m.IPs {
				var n uint64
				for i, u := range x.Uses {
					n += u.Conns
					at[u.Port]++
					if i > 0 && x.Uses[i-1].Port >= u.Port || u.Port >= len(m.Ports) || u.Count < 1 || m.Ports[u.Port].Kind == "port" && u.Count != 1 {
						t.Fatalf("%q: %+v", q, x)
					}
				}
				if want[key{m.Host.Addr, x.Addr}] != n {
					t.Errorf("%q: %s and %s have %d connections, the list says %d", q, m.Host.Addr, x.Addr, n, want[key{m.Host.Addr, x.Addr}])
				}
				if len(x.Act) != 120 || x.Net < -1 || x.Net >= len(m.Nets) {
					t.Fatalf("%q: %+v", q, x)
				}
				inNet[x.Net]++
				conns += n
				got++
			}
			for i, p := range m.Ports {
				if p.Sources != at[i] {
					t.Errorf("%q: %s has %d addresses, %d are drawn", q, p.ID, p.Sources, at[i])
				}
			}
			for i, n := range m.Nets {
				if n.Hosts != inNet[i] || n.Query == "" {
					t.Errorf("%q: %+v holds %d addresses", q, n, inNet[i])
				}
			}
		}
		if got != len(want) || conns != sum.Conns {
			t.Errorf("%q: %d addresses with %d connections, the list has %d with %d", q, got, conns, len(want), sum.Conns)
		}
	}

	// too many: the busiest stay, small hosts keep everything
	f := parse(t, s, "")
	e, drawn := s.Every(f, 100, 8), 0
	for _, m := range e.Parts {
		drawn += len(m.IPs)
		if m.Total < 5 && len(m.IPs) != m.Total {
			t.Errorf("%s lost addresses: %d of %d", m.Host.Addr, len(m.IPs), m.Total)
		}
	}
	if drawn != 100 {
		t.Errorf("%d addresses drawn, want 100", drawn)
	}
	big, _ := s.Rows(parse(t, s, "dst:"+srv), query.Single, query.Order{Key: "conns", Desc: true}, true)
	found := false
	for _, m := range s.Every(parse(t, s, "dst:"+srv), 20, 8).Parts {
		for _, x := range m.IPs {
			found = found || x.Addr == big[0].Src
		}
	}
	if !found {
		t.Errorf("%s has the most connections but is not among the 20 busiest", big[0].Src)
	}
}

// Every address belongs to exactly one block, and blocks do not overlap.
func TestBlocks(t *testing.T) {
	s := set(t, server(), "10.20.4.0/24 Staff")
	r := rand.New(rand.NewSource(1))
	for round := 0; round < 300; round++ {
		var ips []netip.Prefix
		seen := map[netip.Addr]bool{}
		for i := 0; i < 1+r.Intn(200); i++ {
			ip := netip.AddrFrom4([4]byte{[]byte{10, 172, 192, 100, 8}[r.Intn(5)], byte(16 + r.Intn(3)), byte(r.Intn(3)), byte(r.Intn(256))})
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, netip.PrefixFrom(ip, 32))
			}
		}
		b := s.Blocks(ips, 8)
		for _, ip := range ips {
			n := 0
			for _, p := range b {
				if p.Contains(ip.Addr()) {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%v is in %d of %v", ip, n, b)
			}
		}
	}
}

func TestTimeRange(t *testing.T) {
	s := set(t, server(), "")
	all, _ := s.Parse("", query.Range{})
	_, sum := s.Rows(all, query.Single, query.Order{}, true)
	half := s.Slices / 2
	var conns, bytes uint64
	for _, r := range []query.Range{{From: 0, To: half}, {From: half, To: s.Slices}} {
		f, _ := s.Parse("", r)
		_, x := s.Rows(f, query.Single, query.Order{}, true)
		conns += x.Conns
		bytes += x.Up + x.Dn
	}
	if conns != sum.Conns || bytes != sum.Up+sum.Dn {
		t.Errorf("halves have %d connections and %d bytes, the whole %d and %d", conns, bytes, sum.Conns, sum.Up+sum.Dn)
	}
}

func TestCompare(t *testing.T) {
	a, b := server(), server()
	b.Talk("192.168.0.9", 61000, srv, 8443, []byte("x"), []byte("y"))
	a.Talk("192.168.0.8", 61000, srv, 22, []byte("x"), []byte("y"))
	rows := func(c *testcap.Cap) []query.Row {
		s := set(t, c, "")
		r, _ := s.Rows(parse(t, s, ""), query.Single, query.Order{}, true)
		return r
	}
	diff, sum := query.Compare(rows(a), rows(b))
	if sum.New != 1 || sum.Gone != 1 || diff[0].Src != "192.168.0.9" || diff[1].Src != "192.168.0.8" || diff[1].WasConns != 1 {
		t.Errorf("%+v %+v", sum, diff[:2])
	}
}

func TestNames(t *testing.T) {
	n, err := query.ParseNames("# servers\n10.20.30.40\tweb-prod\n10.20.4.0/24 = Staff  # floor 2\n\n10.0.0.0/8 Everything else\n")
	if err != nil {
		t.Fatal(err)
	}
	if n.Host(netip.MustParseAddr(srv)) != "web-prod" {
		t.Error("host name is missing")
	}
	if p, name := n.Net(netip.MustParseAddr("10.20.4.9")); name != "Staff" || p.String() != "10.20.4.0/24" {
		t.Errorf("%v %q", p, name)
	}
	if _, name := n.Net(netip.MustParseAddr("10.9.9.9")); name != "Everything else" {
		t.Errorf("%q", name)
	}
	for _, bad := range []string{"10.20.30.40", "web-prod 10.20.30.40", "10.20.4.0/99 x"} {
		if _, err := query.ParseNames(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSuggest(t *testing.T) {
	s := set(t, server(), "192.168.0.2 nika")
	first := func(q string) string {
		if h := s.Suggest(q, 8); len(h) > 0 {
			return h[0].Query
		}
		return ""
	}
	for q, want := range map[string]string{srv: "dst:" + srv, "nika": "src:192.168.0.2", "443": "port:443/tcp", "src:192.168.0.2": "src:192.168.0.2", "mysql": "port:3306/tcp"} {
		if got := first(q); got != want {
			t.Errorf("%q suggests %q, want %q", q, got, want)
		}
	}
}
