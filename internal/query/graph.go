package query

import (
	"cmp"
	"math"
	"slices"
	"strconv"

	"nakadi/internal/decode"
	"nakadi/internal/engine"
	"nakadi/internal/sniff"
)

// PortNode is a port, or the ports that did not get a mark of their own.
type PortNode struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // port, proto, more, closed
	Port    uint16 `json:"port"`
	Proto   string `json:"proto,omitempty"`
	App     string `json:"app,omitempty"`
	Cat     string `json:"cat"`
	Count   int    `json:"count"` // ports behind this mark
	Query   string `json:"q,omitempty"`
	Status  string `json:"st"`
	Sources int    `json:"srcs"`
	Conns   uint64 `json:"conns"`
	Bytes   uint64 `json:"bytes"`
	Version string `json:"ver,omitempty"`
}

// Link is traffic from one source mark through a port to a destination mark.
type Link struct {
	S      int    `json:"s"`
	P      int    `json:"p"`
	D      int    `json:"d"`
	Up     uint64 `json:"up"`
	Dn     uint64 `json:"dn"`
	Conns  uint64 `json:"conns"`
	Paths  int    `json:"paths"`
	Status string `json:"st"`
	Act    string `json:"act"` // activity over time, one digit per step
}

// Focus tells that the picture is about one address.
type Focus struct {
	Dir      string   `json:"dir"` // in: who reaches it; out: what it reaches
	Addr     string   `json:"addr"`
	Name     string   `json:"name,omitempty"`
	Own      bool     `json:"own,omitempty"`
	Names    []string `json:"names,omitempty"`
	Here     bool     `json:"here,omitempty"`
	In       int      `json:"in"`  // sources that reach it, whatever the filter
	Out      int      `json:"out"` // destinations it reaches
	InPorts  int      `json:"inPorts"`
	OutPorts int      `json:"outPorts"`
}

// Totals of what matches.
type Totals struct {
	Paths   int    `json:"paths"`
	Conns   uint64 `json:"conns"`
	Pkts    uint64 `json:"pkts"`
	Up      uint64 `json:"up"`
	Dn      uint64 `json:"dn"`
	Sources int    `json:"srcs"`
	Dests   int    `json:"dsts"`
	Ports   int    `json:"ports"`
}

// Graph is everything a picture needs.
type Graph struct {
	Focus  *Focus     `json:"focus,omitempty"`
	Totals Totals     `json:"totals"`
	Src    []Node     `json:"src"`
	Ports  []PortNode `json:"ports"`
	Dst    []Node     `json:"dst"`
	Links  []Link     `json:"links"`
	Facets []PortNode `json:"facets"` // ports as if none were chosen, the most used ones
	Others int        `json:"others"` // ports that did not fit into Facets
	Closed int        `json:"closed"` // ports among them that never answered
	Time   Timeline   `json:"time"`
}

// Timeline is traffic per step over the whole capture.
type Timeline struct {
	Step  float64  `json:"step"`  // seconds per step
	Steps int      `json:"steps"` // number of steps
	Per   int      `json:"per"`   // slices per step
	All   []uint64 `json:"all"`
	Sel   []uint64 `json:"sel"`
}

// Limits say how many marks fit the picture. With Once set, sources and
// destinations share their marks, so that every host appears a single time;
// Src is then the limit for all of them.
type Limits struct {
	Src, Ports, Dst int
	Mode            string
	Once            bool
}

const (
	timeSteps = 240
	actSteps  = 120
)

type portKey struct {
	port  uint16
	proto uint8
}

func (k portKey) String() string {
	if !hasPorts(k.proto) {
		return sniff.ProtoName(k.proto)
	}
	return strconv.Itoa(int(k.port)) + "/" + sniff.ProtoName(k.proto)
}

type portStat struct {
	key                   portKey
	apps                  map[sniff.App]uint64
	list                  []uint32 // sources, some more than once
	srcs                  int      // different sources, after tally
	conns, bytes          uint64
	open, refused, silent bool
	version               string
}

// tally counts different sources for ports. stamp has one place per host and
// is shared, so that no port needs a set of its own.
func (s *Set) tally(ports map[portKey]*portStat) {
	stamp, n := make([]uint32, len(s.Hosts)), uint32(0)
	for _, p := range ports {
		n++
		p.srcs = 0
		for _, h := range p.list {
			if stamp[h] != n {
				stamp[h] = n
				p.srcs++
			}
		}
	}
}

func (p *portStat) add(a *engine.Access, x part) {
	if p.apps == nil {
		p.apps = map[sniff.App]uint64{}
	}
	w := uint64(a.Conns)
	if a.Flags&engine.Content != 0 {
		w *= 1000 // seen in the content beats a guess by port
	}
	p.apps[a.App] += w
	p.list = append(p.list, a.Src)
	p.conns += x.conns
	p.bytes += x.up + x.dn
	switch a.Status() {
	case engine.OK:
		p.open = true
	case engine.Refused:
		p.refused = true
	default:
		p.silent = true
	}
	if p.version == "" {
		p.version = a.Version
	}
}

func (p *portStat) app() (best sniff.App) {
	for a, n := range p.apps {
		if m := p.apps[best]; best == sniff.Unknown || a != sniff.Unknown && (n > m || n == m && a < best) {
			best = a
		}
	}
	return
}

func (p *portStat) status() string {
	switch {
	case p.open:
		return "open"
	case p.refused:
		return "refused"
	}
	return "silent"
}

func (p *portStat) node() PortNode {
	app := p.app()
	n := PortNode{ID: p.key.String(), Kind: "port", Port: p.key.port, Proto: sniff.ProtoName(p.key.proto), App: app.Name(), Cat: string(app.Cat()), Count: 1,
		Query: p.key.String(), Status: p.status(), Sources: p.srcs, Conns: p.conns, Bytes: p.bytes, Version: p.version}
	if !hasPorts(p.key.proto) {
		n.Kind = "proto"
	}
	return n
}

// Graph builds the picture for a filter.
func (s *Set) Graph(f *Filter, lim Limits) *Graph {
	g := &Graph{Src: []Node{}, Ports: []PortNode{}, Dst: []Node{}, Links: []Link{}, Facets: []PortNode{}}
	type hit struct {
		a *engine.Access
		p part
	}
	var hits []hit
	srcs, dsts, ports := make([]item, len(s.Hosts)), make([]item, len(s.Hosts)), map[portKey]*portStat{}
	touch := func(it *item, p part) {
		it.seen = true
		it.bytes += p.up + p.dn
		it.conns += p.conns
	}
	f.paths(func(_ int, a *engine.Access, p part) {
		hits = append(hits, hit{a, p})
		touch(&srcs[a.Src], p)
		touch(&dsts[a.Dst], p)
		k := portKey{a.Port, a.Proto}
		x := ports[k]
		if x == nil {
			x = &portStat{key: k}
			ports[k] = x
		}
		x.add(a, p)
		g.Totals.Paths++
		g.Totals.Conns += p.conns
		g.Totals.Pkts += p.pkts
		g.Totals.Up += p.up
		g.Totals.Dn += p.dn
	})
	s.tally(ports)
	g.Totals.Ports = len(ports)

	// place groups the hosts that were touched. Hosts are sorted by address,
	// and so are the items.
	place := func(all []item, limit int) (at []int32, nodes []Node, count int) {
		items := make([]item, 0, min(len(hits), len(all)))
		for h := range all {
			it := &all[h]
			if !it.seen {
				continue
			}
			it.host, it.ip = uint32(h), s.Hosts[h].IP()
			it.weight = weigh(it.bytes, it.conns, int(s.serves[h]))
			if s.Meta.CapturedOn != "" && s.Hosts[h].String() == s.Meta.CapturedOn || h == f.oneSrc || h == f.oneDst {
				it.weight = 1e6 // never hide the address everything is about
			}
			items = append(items, *it)
		}
		cl := s.group(items, limit, lim.Mode)
		at, nodes = make([]int32, len(all)), make([]Node, 0, len(cl))
		for i := range cl {
			for _, it := range cl[i].members {
				at[it.host] = int32(i)
			}
			nodes = append(nodes, s.node(&cl[i]))
		}
		return at, nodes, len(items)
	}
	var srcAt, dstAt []int32
	var srcNodes, dstNodes []Node
	if lim.Once {
		all := make([]item, len(s.Hosts))
		for h := range all {
			a, b := &srcs[h], &dsts[h]
			all[h] = item{seen: a.seen || b.seen, bytes: a.bytes + b.bytes, conns: a.conns + b.conns}
		}
		at, nodes, _ := place(all, lim.Src)
		side := func(m []item) (res []int32, out []Node, count int) { // the marks that have something on this side
			pos := map[int32]int32{}
			res, out = make([]int32, len(m)), []Node{}
			for h := range m {
				if !m[h].seen {
					continue
				}
				count++
				i, ok := pos[at[h]]
				if !ok {
					i = int32(len(out))
					pos[at[h]] = i
					n := nodes[at[h]]
					n.Bytes, n.Conns = 0, 0
					out = append(out, n)
				}
				out[i].Bytes += m[h].bytes
				out[i].Conns += m[h].conns
				res[h] = i
			}
			return
		}
		srcAt, srcNodes, g.Totals.Sources = side(srcs)
		dstAt, dstNodes, g.Totals.Dests = side(dsts)
	} else {
		srcAt, srcNodes, g.Totals.Sources = place(srcs, lim.Src)
		dstAt, dstNodes, g.Totals.Dests = place(dsts, lim.Dst)
	}
	portAt, portNodes := placePorts(ports, lim.Ports)
	g.Src, g.Dst, g.Ports = srcNodes, dstNodes, portNodes

	type linkKey struct{ s, p, d int }
	type linkSum struct {
		Link
		open, refused bool
		act           [actSteps]float64
	}
	links := map[linkKey]*linkSum{}
	var order []*linkSum
	slices_ := max(s.Slices, 1)
	for _, h := range hits {
		k := linkKey{int(srcAt[h.a.Src]), portAt[portKey{h.a.Port, h.a.Proto}], int(dstAt[h.a.Dst])}
		l := links[k]
		if l == nil {
			l = &linkSum{Link: Link{S: k.s, P: k.p, D: k.d}}
			links[k] = l
			order = append(order, l)
		}
		l.Up += h.p.up
		l.Dn += h.p.dn
		l.Conns += h.p.conns
		l.Paths++
		switch h.a.Status() {
		case engine.OK:
			l.open = true
		case engine.Refused:
			l.refused = true
		}
		for i := range h.a.Series {
			b := &h.a.Series[i]
			l.act[int(uint64(b.I)*actSteps/uint64(slices_))] += float64(b.Up + b.Dn + 1)
		}
	}
	slices.SortFunc(order, func(a, b *linkSum) int {
		return cmp.Or(cmp.Compare(b.Up+b.Dn, a.Up+a.Dn), cmp.Compare(a.S, b.S), cmp.Compare(a.P, b.P), cmp.Compare(a.D, b.D))
	})
	sp, dp := make([]map[int]struct{}, len(g.Src)), make([]map[int]struct{}, len(g.Dst))
	for _, l := range order {
		switch {
		case l.open:
			l.Status = "open"
		case l.refused:
			l.Status = "refused"
		default:
			l.Status = "silent"
		}
		l.Act = digits(l.act[:])
		g.Links = append(g.Links, l.Link)
		note(sp, l.S, l.D)
		note(dp, l.D, l.S)
	}
	if slices.ContainsFunc(g.Ports, func(p PortNode) bool { return p.Kind == "more" || p.Kind == "closed" }) {
		type here struct {
			d, p int
			k    portKey
		}
		seen := map[here]struct{}{}
		for _, h := range hits {
			k := portKey{h.a.Port, h.a.Proto}
			x := here{int(dstAt[h.a.Dst]), portAt[k], k}
			if p := &g.Ports[x.p]; p.Kind != "more" && p.Kind != "closed" {
				continue
			}
			if _, ok := seen[x]; ok {
				continue
			}
			seen[x] = struct{}{}
			d := &g.Dst[x.d]
			if d.Folded == nil {
				d.Folded = map[int]Folded{}
			}
			f := Folded{Count: d.Folded[x.p].Count + 1}
			if f.Count == 1 {
				f.Query = k.String()
			}
			d.Folded[x.p] = f
		}
	}
	for i := range g.Src {
		g.Src[i].Peers = len(sp[i])
	}
	for i := range g.Dst {
		g.Dst[i].Peers = len(dp[i])
	}
	s.facets(f, g, ports)
	g.Focus = s.FocusOf(f)
	s.timeline(f, g)
	return g
}

func note(list []map[int]struct{}, i, v int) {
	if list[i] == nil {
		list[i] = map[int]struct{}{}
	}
	list[i][v] = struct{}{}
}

// digits packs activity into one character per step, on a logarithmic scale.
func digits(v []float64) string {
	top := 0.0
	for _, x := range v {
		top = max(top, x)
	}
	out := make([]byte, len(v))
	for i, x := range v {
		out[i] = '0'
		if x > 0 {
			out[i] = byte('1' + int(math.Round(8*math.Log1p(x)/math.Log1p(top))))
		}
	}
	return string(out)
}

func placePorts(m map[portKey]*portStat, limit int) (map[portKey]int, []PortNode) {
	limit = max(limit, 3)
	list := make([]*portStat, 0, len(m))
	var open, closed []*portStat
	for _, p := range m {
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b *portStat) int { // like the list: protocols without ports last
		return cmp.Or(cmp.Compare(btoi(!hasPorts(a.key.proto)), btoi(!hasPorts(b.key.proto))), cmp.Compare(a.key.port, b.key.port), cmp.Compare(a.key.proto, b.key.proto))
	})
	for _, p := range list {
		if p.open {
			open = append(open, p)
		} else {
			closed = append(closed, p)
		}
	}
	at, nodes := make(map[portKey]int, len(m)), []PortNode{}
	single := func(p *portStat) {
		at[p.key] = len(nodes)
		nodes = append(nodes, p.node())
	}
	gather := func(kind string, ps []*portStat) {
		n := PortNode{ID: kind, Kind: kind, Cat: "other", Count: len(ps), Status: "open"}
		srcs := map[uint32]struct{}{}
		refused := false
		for _, p := range ps {
			at[p.key] = len(nodes)
			n.Conns += p.conns
			n.Bytes += p.bytes
			refused = refused || p.refused
			for _, h := range p.list {
				srcs[h] = struct{}{}
			}
		}
		if kind == "closed" {
			n.Status = "silent"
			if refused {
				n.Status = "refused"
			}
		}
		n.Sources = len(srcs)
		nodes = append(nodes, n)
	}
	// Ports that never answered matter one by one only while they are few.
	fold := len(closed) > 4 || len(open)+len(closed) > limit
	if fold && len(closed) < 2 {
		fold = false
	}
	room := limit
	if len(closed) > 0 {
		if fold {
			room--
		} else {
			room -= len(closed)
		}
	}
	if len(open) <= room {
		for _, p := range open {
			single(p)
		}
	} else {
		order := ranked(open, func(p **portStat) (uint64, uint64) { return (*p).bytes, (*p).conns })
		keep := map[int]bool{}
		for _, i := range order[:max(room-1, 1)] {
			keep[i] = true
		}
		var rest []*portStat
		for i, p := range open {
			if keep[i] {
				single(p)
			} else {
				rest = append(rest, p)
			}
		}
		gather("more", rest)
	}
	if fold {
		gather("closed", closed)
	} else {
		for _, p := range closed {
			single(p)
		}
	}
	return at, nodes
}

// facets counts every port that would match if no port had been chosen.
func (s *Set) facets(f *Filter, g *Graph, m map[portKey]*portStat) {
	if len(f.ports)+len(f.notPorts) > 0 {
		m = map[portKey]*portStat{}
		for i := range s.Access {
			a := &s.Access[i]
			if !f.match(a, true) {
				continue
			}
			p, ok := f.within(a)
			if !ok {
				continue
			}
			k := portKey{a.Port, a.Proto}
			x := m[k]
			if x == nil {
				x = &portStat{key: k}
				m[k] = x
			}
			x.add(a, p)
		}
		s.tally(m)
	}
	list := make([]*portStat, 0, len(m))
	for _, p := range m {
		if p.open {
			list = append(list, p)
		} else {
			g.Closed++
		}
	}
	if len(list) == 0 { // nothing answered: the closed ports are the story
		for _, p := range m {
			list = append(list, p)
		}
	}
	slices.SortFunc(list, func(a, b *portStat) int {
		return cmp.Or(cmp.Compare(b.srcs, a.srcs), cmp.Compare(b.bytes, a.bytes), cmp.Compare(a.key.port, b.key.port))
	})
	g.Others = max(len(list)-60, 0)
	for _, p := range list[:min(len(list), 60)] {
		g.Facets = append(g.Facets, p.node())
	}
}

// FocusOf tells whether a filter is about one address, and counts what that
// address does in the whole capture.
func (s *Set) FocusOf(f *Filter) *Focus {
	one, dir := f.oneDst, "in"
	if one < 0 {
		one, dir = f.oneSrc, "out"
	}
	if one < 0 {
		return nil
	}
	h := &s.Hosts[one]
	x := &Focus{Dir: dir, Addr: h.String(), Name: s.label[one], Own: s.Names.Host(h.IP()) != "", Names: h.Names, Here: h.String() == s.Meta.CapturedOn}
	in, out := map[uint32]struct{}{}, map[uint32]struct{}{}
	ip, op := map[portKey]struct{}{}, map[portKey]struct{}{}
	for i := range s.Access {
		a := &s.Access[i]
		if a.Dst == uint32(one) {
			in[a.Src] = struct{}{}
			if a.Status() == engine.OK {
				ip[portKey{a.Port, a.Proto}] = struct{}{}
			}
		}
		if a.Src == uint32(one) {
			out[a.Dst] = struct{}{}
			op[portKey{a.Port, a.Proto}] = struct{}{}
		}
	}
	x.In, x.Out, x.InPorts, x.OutPorts = len(in), len(out), len(ip), len(op)
	return x
}

func (s *Set) timeline(f *Filter, g *Graph) {
	n := max(int(s.Slices), 1)
	per := max((n+timeSteps-1)/timeSteps, 1)
	t := Timeline{Per: per, Steps: (n + per - 1) / per, Step: float64(s.Width) * float64(per) / 1e9}
	t.All, t.Sel = make([]uint64, t.Steps), make([]uint64, t.Steps)
	for i := range s.Access {
		a := &s.Access[i]
		if a.Tunnel != decode.NoTunnel {
			continue
		}
		hit := f.match(a, false)
		for k := range a.Series {
			b := &a.Series[k]
			at := min(int(b.I)/per, t.Steps-1)
			t.All[at] += b.Up + b.Dn
			if hit {
				t.Sel[at] += b.Up + b.Dn
			}
		}
	}
	g.Time = t
}
