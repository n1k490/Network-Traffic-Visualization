package query

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"nakadi/internal/decode"
	"nakadi/internal/engine"
	"nakadi/internal/sniff"
)

// Row is one line of the full list.
type Row struct {
	Src      string   `json:"src"`
	SrcName  string   `json:"srcName,omitempty"`
	SrcHosts int      `json:"srcHosts,omitempty"` // addresses behind a network
	Dst      string   `json:"dst"`
	DstName  string   `json:"dstName,omitempty"`
	DstHosts int      `json:"dstHosts,omitempty"`
	Port     uint16   `json:"port"`
	Proto    string   `json:"proto"`
	App      string   `json:"app,omitempty"`
	Cat      string   `json:"cat"`
	Status   string   `json:"st"`
	Conns    uint64   `json:"conns"`
	Failed   uint64   `json:"failed"` // attempts without success, whole capture
	Up       uint64   `json:"up"`
	Dn       uint64   `json:"dn"`
	Pkts     uint64   `json:"pkts"`
	First    int64    `json:"first"` // milliseconds since the epoch
	Last     int64    `json:"last"`
	Asked    []string `json:"asked,omitempty"` // names the clients asked for
	Version  string   `json:"ver,omitempty"`
	Guessed  bool     `json:"guess,omitempty"`
	Tunnel   string   `json:"tun,omitempty"`
	RTT      uint32   `json:"rtt,omitempty"` // microseconds
	Retrans  uint32   `json:"retr,omitempty"`

	src, dst netip.Addr
	proto    uint8
}

// PortText is "443/tcp", or the protocol when it has no ports.
func (r *Row) PortText() string { return portKey{r.Port, r.proto}.String() }

// HasPort tells whether the protocol uses ports.
func (r *Row) HasPort() bool { return hasPorts(r.proto) }

// Sum adds up a list.
type Sum struct {
	Rows    int    `json:"rows"`
	Sources int    `json:"srcs"`
	Conns   uint64 `json:"conns"`
	Up      uint64 `json:"up"`
	Dn      uint64 `json:"dn"`
	Hidden  int    `json:"hidden"` // paths to ports that never answered, left out
}

// Order says how to sort a list.
type Order struct {
	Key  string // src, dst, port, app, conns, up, dn, bytes, first, last, status
	Desc bool
}

// Blocks covers addresses with networks, going wider until at most limit are
// left. A network that would hold a single address stays that address.
func (s *Set) Blocks(ips []netip.Prefix, limit int) []netip.Prefix {
	steps := []func(ip netip.Addr) netip.Prefix{
		func(ip netip.Addr) netip.Prefix { p, _ := s.network(ip); return p },
		func(ip netip.Addr) netip.Prefix {
			b := 16
			if ip.Is6() {
				b = 48
			}
			p, _ := ip.Prefix(b)
			return p
		},
		natural,
	}
	cur := ips
	for i, wide := range steps {
		if i > 0 && len(cur) <= limit {
			break
		}
		n := map[netip.Prefix][]netip.Prefix{}
		for _, p := range cur {
			w := wide(p.Addr())
			if !w.IsValid() || w.Bits() > p.Bits() {
				w = p
			}
			n[w] = append(n[w], p)
		}
		cur = nil
		for w, in := range n {
			if len(in) == 1 {
				w = in[0]
			}
			cur = append(cur, w)
		}
	}
	slices.SortFunc(cur, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return slices.Compact(cur)
}

// closedShown is how many ports that never answered are shown one by one. A
// port scan leaves thousands of them, and they would bury everything else.
const closedShown = 4

// hides tells whether the ports that never answered are left out of the list.
func (s *Set) hides(f *Filter) bool {
	if len(f.ports) > 0 || !f.anyResult {
		return false // asked for by name
	}
	dead, some := map[service]struct{}{}, false
	f.paths(func(_ int, a *engine.Access, _ part) {
		if s.Answers(a) {
			some = true
		} else {
			dead[service{a.Dst, a.Port, a.Proto}] = struct{}{}
		}
	})
	return some && len(dead) > closedShown
}

// Rows returns every matching path. With mode Networks, sources and
// destinations are listed by network. Unless closed is set, ports that never
// answered anybody are left out when there are many.
func (s *Set) Rows(f *Filter, mode string, order Order, closed bool) ([]Row, Sum) {
	var rows []Row
	hide, hidden := !closed && s.hides(f), 0
	srcs := map[uint32]struct{}{}
	f.paths(func(_ int, a *engine.Access, p part) {
		if hide && !s.Answers(a) {
			hidden++
			return
		}
		srcs[a.Src] = struct{}{}
		src, dst := &s.Hosts[a.Src], &s.Hosts[a.Dst]
		r := Row{Src: src.String(), SrcName: s.label[a.Src], Dst: dst.String(), DstName: s.label[a.Dst], Port: a.Port, Proto: sniff.ProtoName(a.Proto),
			App: a.App.Name(), Cat: string(a.App.Cat()), Status: a.Status().String(), Conns: p.conns, Failed: uint64(a.Refused) + uint64(a.Silent),
			Up: p.up, Dn: p.dn, Pkts: p.pkts, First: a.First / 1e6, Last: a.Last / 1e6, Asked: a.Names, Version: a.Version,
			Guessed: a.Flags&engine.Guessed != 0, RTT: a.RTT, Retrans: a.Retrans, src: src.IP(), dst: dst.IP(), proto: a.Proto}
		if a.Tunnel != decode.NoTunnel {
			r.Tunnel = decode.TunnelName[a.Tunnel]
		}
		rows = append(rows, r)
	})
	if mode == Networks {
		rows = s.byNetwork(rows)
	}
	sum := Sum{Rows: len(rows), Sources: len(srcs), Hidden: hidden}
	for i := range rows {
		sum.Conns += rows[i].Conns
		sum.Up += rows[i].Up
		sum.Dn += rows[i].Dn
	}
	return sortRows(rows, order), sum
}

// Network is the block an address is listed under: the user's own network if
// there is one, otherwise /24 or /64.
func (s *Set) network(ip netip.Addr) (netip.Prefix, string) {
	if p, name := s.Names.Net(ip); p.IsValid() {
		return p, name
	}
	bits := 24
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p, ""
}

const listBlocks = 32 // networks per port in a list by network, before they get wider

// byNetwork merges neighbours: first the sources of each port, then the
// destinations that share a source and a port.
func (s *Set) byNetwork(rows []Row) []Row {
	type key struct {
		other string
		port  uint16
		proto uint8
		tun   string
	}
	fold := func(rows []Row, src bool) []Row {
		side := func(r *Row) (ip *netip.Addr, text, name *string, hosts *int, other string) {
			if src {
				return &r.src, &r.Src, &r.SrcName, &r.SrcHosts, r.Dst
			}
			return &r.dst, &r.Dst, &r.DstName, &r.DstHosts, r.Src
		}
		groups := map[key][]int{}
		var order []key
		for i := range rows {
			_, _, _, _, other := side(&rows[i])
			k := key{other, rows[i].Port, rows[i].proto, rows[i].Tunnel}
			if groups[k] == nil {
				order = append(order, k)
			}
			groups[k] = append(groups[k], i)
		}
		var out []Row
		for _, k := range order {
			var ips []netip.Prefix
			for _, i := range groups[k] {
				ip, text, _, _, _ := side(&rows[i])
				if IsMulticast(*ip) || strings.Contains(*text, "/") {
					continue
				}
				ips = append(ips, netip.PrefixFrom(*ip, ip.BitLen()))
			}
			blocks := s.Blocks(ips, listBlocks)
			at := map[netip.Prefix]int{}
			members := map[int]map[netip.Addr]struct{}{}
			for _, i := range groups[k] {
				r := rows[i]
				ip, text, name, hosts, _ := side(&r)
				one := *ip
				p := netip.Prefix{}
				if n, ok := slices.BinarySearchFunc(blocks, one, func(b netip.Prefix, ip netip.Addr) int {
					if b.Contains(ip) {
						return 0
					}
					return b.Addr().Compare(ip)
				}); ok && !strings.Contains(*text, "/") {
					p = blocks[n]
				}
				if !p.IsValid() || p.IsSingleIP() {
					out = append(out, r)
					continue
				}
				n, ok := at[p]
				if !ok {
					n = len(out)
					at[p] = n
					members[n] = map[netip.Addr]struct{}{}
					*ip, *text, *name = p.Addr(), p.String(), s.Names.NetName(p)
					*hosts = 0
					out = append(out, r)
				} else {
					out[n].merge(&r)
				}
				members[n][one] = struct{}{}
			}
			for n, m := range members {
				_, _, _, hosts, _ := side(&out[n])
				*hosts = len(m)
			}
		}
		return out
	}
	return fold(fold(rows, true), false)
}

func (o *Row) merge(r *Row) {
	o.Conns, o.Failed, o.Up, o.Dn, o.Pkts = o.Conns+r.Conns, o.Failed+r.Failed, o.Up+r.Up, o.Dn+r.Dn, o.Pkts+r.Pkts
	o.First, o.Last = min(o.First, r.First), max(o.Last, r.Last)
	o.Retrans += r.Retrans
	o.RTT = max(o.RTT, r.RTT)
	o.SrcHosts = max(o.SrcHosts, r.SrcHosts)
	o.Guessed = o.Guessed || r.Guessed
	if o.App == "" {
		o.App, o.Cat = r.App, r.Cat
	}
	if o.Version == "" {
		o.Version = r.Version
	}
	if statusRank(r.Status) < statusRank(o.Status) {
		o.Status = r.Status
	}
	for _, n := range r.Asked {
		if len(o.Asked) < 8 && !slices.Contains(o.Asked, n) {
			o.Asked = append(slices.Clip(o.Asked), n)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func statusRank(s string) int {
	switch s {
	case "open":
		return 0
	case "refused":
		return 1
	}
	return 2
}

func sortRows(rows []Row, o Order) []Row {
	base := func(a, b *Row) int {
		return cmp.Or(a.src.Compare(b.src), a.dst.Compare(b.dst), cmp.Compare(a.Port, b.Port), cmp.Compare(a.proto, b.proto), cmp.Compare(a.Src, b.Src))
	}
	by := func(a, b *Row) int {
		switch o.Key {
		case "src":
			return a.src.Compare(b.src)
		case "dst":
			return a.dst.Compare(b.dst)
		case "port": // protocols without ports go last
			return cmp.Or(cmp.Compare(btoi(!a.HasPort()), btoi(!b.HasPort())), cmp.Compare(a.Port, b.Port), cmp.Compare(a.proto, b.proto))
		case "app":
			return cmp.Compare(a.App, b.App)
		case "conns":
			return cmp.Compare(a.Conns, b.Conns)
		case "up":
			return cmp.Compare(a.Up, b.Up)
		case "dn":
			return cmp.Compare(a.Dn, b.Dn)
		case "pkts":
			return cmp.Compare(a.Pkts, b.Pkts)
		case "first":
			return cmp.Compare(a.First, b.First)
		case "last":
			return cmp.Compare(a.Last, b.Last)
		case "status":
			return cmp.Compare(statusRank(a.Status), statusRank(b.Status))
		}
		return cmp.Compare(a.Up+a.Dn, b.Up+b.Dn)
	}
	// rows are large, so their positions are sorted and each row moves once
	at := make([]int32, len(rows))
	for i := range at {
		at[i] = int32(i)
	}
	slices.SortFunc(at, func(x, y int32) int {
		a, b := &rows[x], &rows[y]
		c := by(a, b)
		if o.Desc {
			c = -c
		}
		if c == 0 && o.Key == "port" { // inside a port, the busiest source first
			c = cmp.Compare(b.Up+b.Dn, a.Up+a.Dn)
		}
		if c == 0 {
			c = base(a, b)
		}
		return cmp.Or(c, cmp.Compare(x, y))
	})
	out := make([]Row, len(rows))
	for i, x := range at {
		out[i] = rows[x]
	}
	return out
}

// ConnRow is one connection of a path.
type ConnRow struct {
	Sport  uint16 `json:"sport"`
	Status string `json:"st"`
	Pkts   uint32 `json:"pkts"`
	Up     uint64 `json:"up"`
	Dn     uint64 `json:"dn"`
	First  int64  `json:"first"`
	Last   int64  `json:"last"`
}

// Conns lists single connections of the matching paths, oldest first.
func (s *Set) Connections(f *Filter, limit int) (out []ConnRow, total int) {
	want := map[uint32]bool{}
	f.paths(func(i int, _ *engine.Access, _ part) { want[uint32(i)] = true })
	from, to := int64(-1<<63), int64(1<<63-1)
	if !f.Range.All() {
		from, to = s.T0+int64(f.Range.From)*s.Width, s.T0+int64(f.Range.To)*s.Width
	}
	for i := range s.Conns {
		c := &s.Conns[i]
		if !want[c.Access] || c.Last < from || c.First >= to {
			continue
		}
		total++
		out = append(out, ConnRow{c.Sport, c.Result.String(), c.Pkts, c.Up, c.Dn, c.First / 1e6, c.Last / 1e6})
	}
	slices.SortStableFunc(out, func(a, b ConnRow) int { return cmp.Compare(a.First, b.First) })
	if len(out) > limit {
		out = out[:limit]
	}
	return
}

// Paths gives access to raw paths for exports.
func (s *Set) Paths(f *Filter, fn func(i int, a *engine.Access)) {
	f.paths(func(i int, a *engine.Access, _ part) { fn(i, a) })
}
