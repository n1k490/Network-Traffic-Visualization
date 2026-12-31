package query

import (
	"cmp"
	"math"
	"net/netip"
	"slices"

	"nakadi/internal/engine"
)

// Node is one mark in a picture: an address, a network, or "the rest".
type Node struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // host, net, internet, private, multicast, rest
	Name  string `json:"name,omitempty"`
	Own   bool   `json:"own,omitempty"` // the user gave this name
	Addr  string `json:"addr,omitempty"`
	Hosts int    `json:"hosts"`
	Query string `json:"q,omitempty"` // value for src: or dst:
	Here  bool   `json:"here,omitempty"`
	Bytes uint64 `json:"bytes"`
	Conns uint64 `json:"conns"`
	Peers int    `json:"peers"`
	Part  bool   `json:"part,omitempty"` // some of its addresses are shown separately

	Folded map[int]Folded `json:"fold,omitempty"` // for marks that stand for several ports: how many of them are here
}

// Folded is the part of a group of ports that one destination has.
type Folded struct {
	Count int    `json:"n"`
	Query string `json:"q,omitempty"` // the port, when it is a single one
}

type item struct {
	seen         bool
	host         uint32
	ip           netip.Addr
	bytes, conns uint64
	weight       float64 // how much is lost when the address disappears in a group
}

type cluster struct {
	kind    string
	prefix  netip.Prefix
	name    string
	members []item
	inside  []cluster // what was folded into it
	partial bool      // some of its addresses have marks of their own
}

func (c *cluster) cost() (w float64) {
	for i := range c.members {
		w += c.members[i].weight
	}
	return
}

// natural is the private block an address belongs to, wide enough to hold a
// whole company and still mean something.
func natural(ip netip.Addr) netip.Prefix {
	for _, p := range blocks {
		if p.Contains(ip) {
			return p
		}
	}
	return netip.Prefix{}
}

var blocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// Grouping modes.
const (
	Auto     = "auto" // networks only when there are too many addresses
	Networks = "net"  // always by network
	Single   = "ip"   // never by network
)

// group folds addresses into at most limit clusters. Neighbours fold first,
// and addresses that serve something fold last.
func (s *Set) group(items []item, limit int, mode string) []cluster {
	limit = max(limit, 3)
	var multi, local, public []item
	for _, it := range items {
		switch {
		case IsMulticast(it.ip):
			multi = append(multi, it)
		case engine.Public(it.ip):
			public = append(public, it)
		default:
			local = append(local, it)
		}
	}
	var out []cluster
	if len(multi) > 1 && (len(items) > limit || mode == Networks) {
		out = append(out, cluster{kind: "multicast", members: multi})
	} else {
		out = append(out, singles(multi)...)
	}
	if mode == Single {
		return append(out, top(append(local, public...), limit-len(out), "rest")...)
	}
	room := limit - len(out)
	keep := 0 // seats for the internet
	if len(public) > 0 {
		keep = min(len(public), max(2, room/3))
	}
	out = append(out, s.locals(local, max(room-keep, 1), mode)...)
	out = append(out, s.publics(public, max(limit-len(out), 1), mode)...)
	if mode == Networks {
		return openUp(unfold(out, limit, true), limit, true)
	}
	return standOut(openUp(unfold(out, limit, false), limit, false), limit)
}

// nested tells whether a group was made of smaller networks.
func (c *cluster) nested() bool {
	return slices.ContainsFunc(c.inside, func(x cluster) bool { return x.kind == "net" })
}

// unfold opens groups again while there is room, small ones first.
func unfold(cl []cluster, limit int, nets bool) []cluster {
	for {
		best := -1
		for i := range cl {
			if nets && !cl[i].nested() {
				continue
			}
			if n := len(cl[i].inside); n > 0 && len(cl)-1+n <= limit && (best < 0 || n < len(cl[best].inside)) {
				best = i
			}
		}
		if best < 0 {
			return cl
		}
		in := cl[best].inside
		cl = append(append(cl[:best:best], cl[best+1:]...), in...)
	}
}

// openUp looks into groups that are too large to be opened: when a few of the
// networks inside say most about a group of clients, they get marks of their own.
func openUp(cl []cluster, limit int, always bool) []cluster {
	order := make([]int, len(cl))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(len(cl[b].members), len(cl[a].members)) })
	var extra []cluster
	for _, i := range order {
		c := &cl[i]
		if !c.nested() {
			continue
		}
		servers := 0
		for k := range c.members {
			if c.members[k].weight >= server {
				servers++
			}
		}
		room := limit - len(cl) - len(extra)
		if !always {
			if servers*2 > len(c.members) { // servers are told apart by address
				continue
			}
			room -= min(servers, limit/3)
		}
		if room < 2 {
			continue
		}
		sum := func(m []item) (hosts, bytes, conns float64) {
			for k := range m {
				bytes += float64(m[k].bytes)
				conns += float64(m[k].conns)
			}
			return float64(len(m)), bytes + 1, conns + 1
		}
		hosts, bytes, conns := sum(c.members)
		share := make([]float64, len(c.inside))
		best := make([]int, len(c.inside))
		for k := range c.inside {
			h, b, n := sum(c.inside[k].members)
			share[k], best[k] = (h/hosts+b/bytes+n/conns)/3, k
		}
		slices.SortStableFunc(best, func(a, b int) int { return cmp.Compare(share[b], share[a]) })
		if !always { // many small networks say less than the one around them
			covered, n := 0.0, 0
			for n < min(room, len(best)) && share[best[n]] >= .06 {
				covered += share[best[n]]
				n++
			}
			if covered < .5 {
				continue
			}
			room = n
		}
		var rest []item
		for r, k := range best {
			if r < room {
				extra = append(extra, c.inside[k])
			} else {
				rest = append(rest, c.inside[k].members...)
			}
		}
		slices.SortFunc(rest, func(a, b item) int { return cmp.Compare(a.host, b.host) })
		c.members, c.inside, c.partial = rest, nil, true
	}
	return append(slices.DeleteFunc(cl, func(c cluster) bool { return len(c.members) == 0 }), extra...)
}

// server is the least weight of an address that answers on some port.
const server = 4

// standOut gives marks of their own to addresses that would be missed inside a
// network: servers as long as there is room, and clients that do much more
// than their neighbours.
func standOut(cl []cluster, limit int) []cluster {
	type ref struct {
		c, m         int
		bytes, conns uint64
		weight       float64
	}
	var refs []ref
	var bytes, conns uint64
	few := len(cl) <= 2 // a network was opened: show who is inside
	for i := range cl {
		c := &cl[i]
		var b, n uint64
		for _, m := range c.members {
			b += m.bytes
			n += m.conns
		}
		bytes += b
		conns += n
		if k := uint64(len(c.members)); k > 2 && c.kind != "multicast" {
			for j, m := range c.members {
				if few || m.weight >= server || m.bytes > 4*b/k || m.conns > 4*n/k+2 {
					refs = append(refs, ref{i, j, m.bytes, m.conns, m.weight})
				}
			}
		}
	}
	room := limit - len(cl)
	if room <= 0 || len(refs) == 0 {
		return cl
	}
	order := ranked(refs, func(r *ref) (uint64, uint64) { return r.bytes, r.conns })
	class := func(r *ref) int {
		switch {
		case r.weight > 1e5: // the address everything is about
			return 0
		case r.weight >= server:
			return 1
		}
		return 2
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(class(&refs[a]), class(&refs[b])) })
	out := map[int]map[int]bool{}
	var alone []cluster
	clients := 0
	for _, i := range order {
		if len(alone) >= room {
			break
		}
		r := refs[i]
		if !few && class(&r) == 2 {
			if clients >= limit/3 || r.bytes*400 < bytes && r.conns*400 < conns { // under a quarter of a percent of everything
				continue
			}
			clients++
		}
		if out[r.c] == nil {
			out[r.c] = map[int]bool{}
		}
		out[r.c][r.m] = true
		alone = append(alone, cluster{kind: "host", members: cl[r.c].members[r.m : r.m+1 : r.m+1]})
	}
	for i, gone := range out {
		var rest []item
		for j, m := range cl[i].members {
			if !gone[j] {
				rest = append(rest, m)
			}
		}
		cl[i].members, cl[i].partial, cl[i].inside = rest, true, nil
		if len(rest) == 1 {
			cl[i].kind, cl[i].partial = "host", false
		}
	}
	return append(slices.DeleteFunc(cl, func(c cluster) bool { return len(c.members) == 0 }), alone...)
}

func singles(items []item) []cluster {
	out := make([]cluster, len(items))
	for i := range items {
		out[i] = cluster{kind: "host", members: items[i : i+1]}
	}
	return out
}

// top keeps the most telling addresses and gathers the others in one cluster.
func top(items []item, limit int, kind string) []cluster {
	if len(items) <= limit {
		return singles(items)
	}
	if limit <= 1 {
		return []cluster{{kind: kind, members: items}}
	}
	order := ranked(items, func(x *item) (uint64, uint64) { return x.bytes, x.conns })
	first, rest := make([]item, 0, limit-1), make([]item, 0, len(items))
	for i, k := range order {
		if i < limit-1 {
			first = append(first, items[k])
		} else {
			rest = append(rest, items[k])
		}
	}
	return append(singles(first), cluster{kind: kind, members: rest})
}

// ranked orders by traffic and by number of connections in turn, so that a
// quiet address with thousands of attempts is not overlooked.
func ranked[T any](list []T, by func(*T) (bytes, conns uint64)) []int {
	a, b := make([]int, len(list)), make([]int, len(list))
	for i := range list {
		a[i], b[i] = i, i
	}
	slices.SortStableFunc(a, func(x, y int) int { p, _ := by(&list[x]); q, _ := by(&list[y]); return cmp.Compare(q, p) })
	slices.SortStableFunc(b, func(x, y int) int { _, p := by(&list[x]); _, q := by(&list[y]); return cmp.Compare(q, p) })
	seen, out := make([]bool, len(list)), make([]int, 0, len(list))
	for i := range a {
		for _, k := range [2]int{a[i], b[i]} {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

func (s *Set) locals(items []item, limit int, mode string) []cluster {
	cur := singles(items)
	fold := func(limit, least int, key func(c *cluster) netip.Prefix, name func(p netip.Prefix) string) {
		if len(cur) <= limit {
			return
		}
		by := map[netip.Prefix][]int{}
		for i := range cur {
			if p := key(&cur[i]); p.IsValid() && (cur[i].kind == "host" || cur[i].prefix.Bits() > p.Bits()) {
				by[p] = append(by[p], i)
			}
		}
		type cand struct {
			p    netip.Prefix
			list []int
			gain float64
		}
		var cands []cand
		for p, list := range by {
			if len(list) < least {
				continue
			}
			var w float64
			for _, i := range list {
				w += cur[i].cost()
			}
			cands = append(cands, cand{p, list, float64(len(list)-1) / w})
		}
		slices.SortFunc(cands, func(a, b cand) int {
			return cmp.Or(cmp.Compare(b.gain, a.gain), cmp.Compare(len(b.list), len(a.list)), a.p.Addr().Compare(b.p.Addr()))
		})
		gone := make([]bool, len(cur))
		left := len(cur)
		var made []cluster
		for _, c := range cands {
			if left <= limit {
				break
			}
			n := cluster{kind: "net", prefix: c.p, name: name(c.p)}
			for _, i := range c.list {
				n.members = append(n.members, cur[i].members...)
				n.inside = append(n.inside, cur[i])
				gone[i] = true
			}
			made = append(made, n)
			left -= len(c.list) - 1
		}
		if len(made) == 0 {
			return
		}
		next := made
		for i := range cur {
			if !gone[i] {
				next = append(next, cur[i])
			}
		}
		cur = next
	}
	at := func(v4, v6 int) func(c *cluster) netip.Prefix {
		return func(c *cluster) netip.Prefix {
			ip := c.members[0].ip
			b := v4
			if ip.Is6() {
				b = v6
			}
			p, _ := ip.Prefix(b)
			return p
		}
	}
	named := func(p netip.Prefix) string { return s.Names.NetName(p) }
	target := limit
	if mode == Networks {
		target = 0
	}
	fold(target, 2, func(c *cluster) netip.Prefix { p, _ := s.Names.Net(c.members[0].ip); return p }, named)
	fold(target, 2, at(24, 64), named)
	fold(limit, 2, at(16, 48), named)
	fold(limit, 2, func(c *cluster) netip.Prefix { return natural(c.members[0].ip) }, named)
	if len(cur) > limit { // many small private blocks: keep the biggest, gather the rest
		slices.SortStableFunc(cur, func(a, b cluster) int { return cmp.Compare(b.cost(), a.cost()) })
		rest := cluster{kind: "private"}
		for _, c := range cur[limit-1:] {
			rest.members = append(rest.members, c.members...)
		}
		cur = append(cur[:limit-1:limit-1], rest)
	}
	return cur
}

func (s *Set) publics(items []item, limit int, mode string) []cluster {
	if len(items) <= limit && mode != Networks {
		return singles(items)
	}
	// networks that send a visible share of the addresses, a CDN for example
	least := max(4, len(items)/25)
	if mode == Networks {
		least = 2
	}
	var nets []cluster
	left := items
	pick := func(key func(ip netip.Addr) netip.Prefix, least int) {
		type run struct {
			p    netip.Prefix
			list []item
		}
		var runs []run
		size := map[netip.Prefix]int{} // a named network inside another one splits it in two runs
		for i := 0; i < len(left); {
			p, k := key(left[i].ip), i+1
			for k < len(left) && p.IsValid() && key(left[k].ip) == p {
				k++
			}
			runs = append(runs, run{p, left[i:k:k]})
			if p.IsValid() {
				size[p] += k - i
			}
			i = k
		}
		var rest []item
		at := map[netip.Prefix]int{}
		for _, r := range runs {
			if !r.p.IsValid() || size[r.p] < least {
				rest = append(rest, r.list...)
				continue
			}
			n, ok := at[r.p]
			if !ok {
				n = len(nets)
				at[r.p] = n
				nets = append(nets, cluster{kind: "net", prefix: r.p, name: s.Names.NetName(r.p)})
			}
			nets[n].members = append(nets[n].members, r.list...)
		}
		for _, n := range at {
			if len(nets[n].members) <= limit { // only what fits can be opened again
				nets[n].inside = singles(nets[n].members)
			}
		}
		left = rest
	}
	bits := func(v4, v6 int) func(ip netip.Addr) netip.Prefix {
		return func(ip netip.Addr) netip.Prefix {
			b := v4
			if ip.Is6() {
				b = v6
			}
			p, _ := ip.Prefix(b)
			return p
		}
	}
	pick(func(ip netip.Addr) netip.Prefix { p, _ := s.Names.Net(ip); return p }, 2)
	pick(bits(24, 48), least)
	pick(bits(16, 32), max(least, 6))
	if len(nets)+len(left) <= limit {
		return append(nets, singles(left)...)
	}
	if limit <= 1 {
		return []cluster{{kind: "internet", members: items}}
	}
	// One client out of hundreds means nothing by itself: only networks, servers
	// and clients that do much more than the others get a seat.
	type seat struct {
		c            cluster
		bytes, conns uint64
	}
	var bytes, conns uint64
	for i := range items {
		bytes += items[i].bytes
		conns += items[i].conns
	}
	n := uint64(len(items))
	var seats []seat
	for _, c := range nets {
		x := seat{c: c}
		for i := range c.members {
			x.bytes += c.members[i].bytes
			x.conns += c.members[i].conns
		}
		seats = append(seats, x)
	}
	rest := cluster{kind: "internet"}
	for i := range left {
		if m := &left[i]; m.weight >= server || m.bytes > 4*bytes/n || m.conns > 4*conns/n+2 {
			seats = append(seats, seat{cluster{kind: "host", members: left[i : i+1 : i+1]}, m.bytes, m.conns})
		} else {
			rest.members = append(rest.members, *m)
		}
	}
	var out []cluster
	for k, i := range ranked(seats, func(x *seat) (uint64, uint64) { return x.bytes, x.conns }) {
		if k < limit-1 {
			out = append(out, seats[i].c)
		} else {
			rest.members = append(rest.members, seats[i].c.members...)
		}
	}
	if len(rest.members) <= limit-len(out) {
		return append(out, singles(rest.members)...)
	}
	rest.partial = len(out) > 0
	return append(out, rest)
}

// node describes a cluster for the picture.
func (s *Set) node(c *cluster) Node {
	n := Node{Kind: c.kind, Hosts: len(c.members), Name: c.name, Part: c.partial}
	for i := range c.members {
		m := &c.members[i]
		n.Bytes += m.bytes
		n.Conns += m.conns
	}
	switch c.kind {
	case "host":
		h := c.members[0].host
		n.Addr, n.Name = s.Hosts[h].String(), s.label[h]
		if s.Hosts[h].IP().BitLen() != int(s.Hosts[h].Bits) { // kept by network since a flood
			n.Kind = "net"
			n.Hosts = 0
		}
		n.ID, n.Query = n.Addr, n.Addr
		n.Own = s.Names.Host(s.Hosts[h].IP()) != ""
		n.Here = n.Addr == s.Meta.CapturedOn
	case "net":
		n.Own = n.Name != ""

		n.Addr = c.prefix.String()
		n.ID, n.Query = n.Addr, n.Addr
	default:
		n.ID = c.kind
		n.Query = c.kind
		if c.kind == "rest" {
			n.Query = ""
		}
	}
	return n
}

func weigh(bytes, conns uint64, serves int) float64 {
	return 1 + math.Log10(1+float64(bytes))/12 + math.Log10(1+float64(conns))/12 + 3*float64(min(serves, 4))
}
