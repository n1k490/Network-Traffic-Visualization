package engine

import (
	"cmp"
	"slices"

	"nakadi/internal/decode"
	"nakadi/internal/sniff"
)

// Finish closes open connections and builds the dataset. The engine cannot be
// used afterwards.
func (e *Engine) Finish() *Dataset {
	for _, f := range e.flows {
		e.finish(f)
	}
	e.settle()

	list := make([]*access, 0, len(e.acc))
	for _, a := range e.acc {
		list = append(list, a)
	}
	e.acc, e.flows, e.pool = nil, nil, nil
	slices.SortFunc(list, func(x, y *access) int {
		if c := cmp.Compare(y.bytes[0]+y.bytes[1], x.bytes[0]+x.bytes[1]); c != 0 {
			return c
		}
		if c := cmp.Compare(x.key.src, y.key.src); c != 0 {
			return c
		}
		if c := cmp.Compare(x.key.dst, y.key.dst); c != 0 {
			return c
		}
		if c := cmp.Compare(x.key.port, y.key.port); c != 0 {
			return c
		}
		if c := cmp.Compare(x.key.proto, y.key.proto); c != 0 {
			return c
		}
		return cmp.Compare(x.key.tun, y.key.tun)
	})
	// Hosts in the order of their addresses, so that neighbours stay together.
	order := make([]uint32, len(e.hosts))
	for i := range order {
		order[i] = uint32(i)
	}
	slices.SortFunc(order, func(x, y uint32) int {
		a, b := &e.hosts[x], &e.hosts[y]
		return cmp.Or(a.IP().Compare(b.IP()), cmp.Compare(a.Bits, b.Bits))
	})
	hosts, pkts, moved := make([]Host, len(order)), make([]uint64, len(order)), make([]uint32, len(order))
	for i, x := range order {
		hosts[i], pkts[i], moved[x] = e.hosts[x], e.hostPkts[x], uint32(i)
	}
	e.hosts, e.hostPkts, e.hostIdx = hosts, pkts, nil
	for _, a := range list {
		a.key.src, a.key.dst = moved[a.key.src], moved[a.key.dst]
	}
	d := &Dataset{Meta: e.meta, Hosts: e.hosts, T0: e.t0, Width: int64(sliceUnit) << e.exp, Access: make([]Access, len(list))}
	if e.started {
		d.Slices = uint32(uint64(max(e.meta.Last-e.t0, 0))/sliceUnit>>e.exp) + 1
	}
	for i, a := range list {
		a.index = uint32(i)
		if a.series.exp < e.exp {
			a.series.coarsen(e.exp)
		}
		app := a.app
		if app == sniff.Unknown {
			if app = sniff.ByPort(a.key.proto, a.key.port); app == sniff.Unknown {
				app = sniff.ByProto(a.key.proto)
			}
		}
		flags := uint8(0)
		if a.guessed {
			flags |= Guessed
		}
		if a.content {
			flags |= Content
		}
		if a.key.tun != decode.NoTunnel {
			flags |= Tunneled
		}
		out := Access{Src: a.key.src, Dst: a.key.dst, Port: a.key.port, Proto: a.key.proto, Tunnel: a.key.tun, Flags: flags, App: app, Weak: a.weak,
			Conns: a.conns, Open: a.open, Refused: a.refused, Silent: a.silent, Retrans: a.retrans, PktsUp: a.pkts[0], PktsDn: a.pkts[1],
			Up: a.bytes[0], Dn: a.bytes[1], First: a.first, Last: a.last, Version: a.version, Series: append(make([]Bucket, 0, len(a.series.b)), a.series.b...)}
		a.series.b = nil
		if a.rttN > 0 {
			out.RTT = uint32(min(a.rttSum/uint64(a.rttN), 1<<32-1))
		}
		for _, n := range a.names {
			out.Names = append(out.Names, n.name)
		}
		if a.open > 0 && a.key.proto != decode.ProtoICMP && a.key.proto != decode.ProtoICMPv6 {
			d.Hosts[a.key.dst].Server = true
		}
		d.Access[i] = out
	}
	d.Conns = make([]Conn, 0, len(e.conns))
	for _, c := range e.conns {
		a, sport, b := c.acc, c.sport, c.bytes
		for a.mergedTo != nil {
			if a.flipped {
				sport, b[0], b[1] = c.other, b[1], b[0]
			}
			a = a.mergedTo
		}
		d.Conns = append(d.Conns, Conn{Access: a.index, Sport: sport, Result: c.res, Pkts: c.pkts, Up: b[0], Dn: b[1], First: c.first, Last: c.last})
	}
	slices.SortFunc(d.Conns, func(x, y Conn) int {
		if c := cmp.Compare(x.Access, y.Access); c != 0 {
			return c
		}
		return cmp.Compare(x.First, y.First)
	})
	e.nameHosts(d)
	e.describe(d)
	d.Findings = find(d)
	*e = Engine{}
	return d
}

// settle decides the direction of connections that began before the capture.
func (e *Engine) settle() {
	peers := map[endpoint]int{}
	for _, a := range e.loose {
		k := a.flow
		peers[endpoint{k.a, k.pa, k.proto}]++
		peers[endpoint{k.b, k.pb, k.proto}]++
	}
	for _, a := range e.loose {
		k := a.flow
		x, y := endpoint{k.a, k.pa, k.proto}, endpoint{k.b, k.pb, k.proto}
		_, lx := e.listeners[x]
		_, ly := e.listeners[y]
		aServes, sure := false, true
		switch {
		case a.cli >= 0:
			aServes = a.cli == 1
		case lx != ly:
			aServes = lx
		default:
			sure = false
			px, py := sniff.ByPort(k.proto, k.pa) != sniff.Unknown, sniff.ByPort(k.proto, k.pb) != sniff.Unknown
			switch {
			case px != py:
				aServes = px
			case peers[x] != peers[y]:
				aServes = peers[x] > peers[y]
			default:
				aServes = k.pa < k.pb
			}
		}
		var to *access
		if aServes {
			to = e.path(k.b, k.a, k.pa, k.proto, k.tun)
		} else {
			to = e.path(k.a, k.b, k.pb, k.proto, k.tun)
		}
		a.mergedTo, a.flipped = to, aServes
		up, dn := 0, 1
		if aServes {
			up, dn = 1, 0
		}
		if to.conns == 0 {
			to.first, to.guessed = a.first, !sure
		}
		to.guessed = to.guessed && !sure
		to.first, to.last = min(to.first, a.first), max(to.last, a.last)
		to.conns += a.conns
		to.open += a.open
		to.refused += a.refused
		to.silent += a.silent
		to.retrans += a.retrans
		to.weak |= a.weak
		to.pkts[0] += a.pkts[up]
		to.pkts[1] += a.pkts[dn]
		to.bytes[0] += a.bytes[up]
		to.bytes[1] += a.bytes[dn]
		if a.content && !to.content {
			to.app, to.content = a.app, true
		}
		if to.version == "" {
			to.version = a.version
		}
		for _, n := range a.names {
			to.names = bump(to.names, n.name)
		}
		to.series.merge(&a.series, e.exp, aServes)
	}
	e.loose = nil
}

func (s *series) merge(o *series, exp uint8, flip bool) {
	if s.exp < exp {
		s.coarsen(exp)
	}
	if o.exp < exp {
		o.coarsen(exp)
	}
	out := make([]Bucket, 0, len(s.b)+len(o.b))
	i, j := 0, 0
	for i < len(s.b) || j < len(o.b) {
		if j == len(o.b) || i < len(s.b) && s.b[i].I < o.b[j].I {
			out = append(out, s.b[i])
			i++
			continue
		}
		b := o.b[j]
		if flip {
			b.Up, b.Dn = b.Dn, b.Up
		}
		j++
		if i < len(s.b) && s.b[i].I == b.I {
			c := s.b[i]
			b.Conns, b.Pkts, b.Up, b.Dn = b.Conns+c.Conns, b.Pkts+c.Pkts, b.Up+c.Up, b.Dn+c.Dn
			i++
		}
		out = append(out, b)
	}
	s.b = out
}

// nameHosts picks the best name seen for each address.
func (e *Engine) nameHosts(d *Dataset) {
	for i := range d.Hosts {
		h := &d.Hosts[i]
		if h.IP().BitLen() != int(h.Bits) {
			continue
		}
		n := e.names[h.Addr]
		if n == nil {
			continue
		}
		best := 0
		for k := range n.names {
			h.Names = append(h.Names, n.names[k].name)
			if n.rank[k] > n.rank[best] || n.rank[k] == n.rank[best] && n.names[k].n > n.names[best].n {
				best = k
			}
		}
		h.Name = n.names[best].name
	}
}

// describe fills in what is known about the capture as a whole.
func (e *Engine) describe(d *Dataset) {
	m := &d.Meta
	m.NonIP = e.noise
	for k, n := range e.kinds {
		if n > 0 && k != decode.KindIP {
			m.NonIP[decode.KindName[k]] += n
		}
	}
	// A capture taken on a machine has that machine in nearly every packet.
	var total uint64
	best := -1
	for i := range d.Hosts {
		if e.hostPkts[i] == 0 {
			continue
		}
		if best < 0 || e.hostPkts[i] > e.hostPkts[best] {
			best = i
		}
	}
	for i := range d.Access {
		if a := &d.Access[i]; a.Tunnel == decode.NoTunnel && !multicast(d.Hosts[a.Dst].Addr) {
			total += a.PktsUp + a.PktsDn
		}
	}
	if best >= 0 && total > 0 {
		h := &d.Hosts[best]
		peers := map[uint32]struct{}{}
		for i := range d.Access {
			a := &d.Access[i]
			if a.Src == uint32(best) {
				peers[a.Dst] = struct{}{}
			} else if a.Dst == uint32(best) {
				peers[a.Src] = struct{}{}
			}
			if len(peers) > 2 {
				break
			}
		}
		if len(peers) >= 2 && float64(e.hostPkts[best]) >= .95*float64(total) && !multicast(h.Addr) {
			m.CapturedOn = h.String()
		}
	}
}
