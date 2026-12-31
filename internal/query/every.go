package query

import (
	"cmp"
	"net/netip"
	"slices"

	"nakadi/internal/engine"
)

// Every is the answer behind the picture that draws each address by itself.
type Every struct {
	Dir   string    `json:"dir"` // in: the hosts are destinations; out: the host is the source
	Parts []Meeting `json:"parts"`
	More  int       `json:"more"` // hosts that did not get a part
}

// Meeting is one host with all addresses on the other side.
type Meeting struct {
	Host  Node       `json:"host"`
	Total int        `json:"total"` // addresses that match; IPs may hold fewer
	Ports []PortNode `json:"ports"`
	Nets  []Node     `json:"nets"`
	IPs   []IP       `json:"ips"`
}

// IP is one address on the other side.
type IP struct {
	Addr string `json:"a"`
	Name string `json:"name,omitempty"`
	Own  bool   `json:"own,omitempty"`
	Here bool   `json:"here,omitempty"`
	Net  int    `json:"net"` // position in Nets, -1 when no network of its own is shown
	Uses []Use  `json:"uses"`
	Act  string `json:"act"` // activity over time, one digit per step
}

// Use is what an address did on one port.
type Use struct {
	Port   int    `json:"p"` // position in Ports
	Conns  uint64 `json:"c"`
	Up     uint64 `json:"u"`
	Dn     uint64 `json:"d"`
	Status string `json:"s"`
	Count  int    `json:"n"` // ports, when the mark stands for several
}

const (
	mostParts = 60 // hosts in one picture
	fewest    = 3  // addresses that are worth a box
)

// Every lists each address that matches, host by host. When there are more
// than limit, the busiest are kept and Total tells the full number.
func (s *Set) Every(f *Filter, limit, ports int) *Every {
	out := &Every{Dir: "in", Parts: []Meeting{}}
	if f.oneDst < 0 && f.oneSrc >= 0 {
		out.Dir = "out"
	}
	var hits []meet
	f.paths(func(i int, a *engine.Access, p part) {
		h := meet{a.Dst, a.Src, int32(i), p}
		if out.Dir == "out" {
			h.host, h.peer = a.Src, a.Dst
		}
		hits = append(hits, h)
	})
	slices.SortFunc(hits, func(a, b meet) int {
		return cmp.Or(cmp.Compare(a.host, b.host), cmp.Compare(a.peer, b.peer), cmp.Compare(a.at, b.at))
	})
	type run struct {
		hits  []meet
		peers int
		bytes uint64
		here  bool
	}
	var runs []run
	for i := 0; i < len(hits); {
		r, k := run{here: s.Meta.CapturedOn != "" && s.Hosts[hits[i].host].String() == s.Meta.CapturedOn}, i
		for ; k < len(hits) && hits[k].host == hits[i].host; k++ {
			if k == i || hits[k].peer != hits[k-1].peer {
				r.peers++
			}
			r.bytes += hits[k].p.up + hits[k].p.dn
		}
		r.hits = hits[i:k]
		runs = append(runs, r)
		i = k
	}
	// the host where the capture was taken comes first, then the most visited
	slices.SortStableFunc(runs, func(a, b run) int {
		return cmp.Or(cmp.Compare(btoi(b.here), btoi(a.here)), cmp.Compare(b.peers, a.peers), cmp.Compare(b.bytes, a.bytes))
	})
	if len(runs) > mostParts {
		out.More = len(runs) - mostParts
		runs = runs[:mostParts]
	}
	need := make([]int, len(runs))
	for i := range runs {
		need[i] = runs[i].peers
	}
	for i, n := range share(need, limit) {
		out.Parts = append(out.Parts, s.meeting(runs[i].hits, runs[i].peers, n, ports))
	}
	return out
}

type meet struct {
	host, peer uint32
	at         int32 // position in Access
	p          part
}

// share gives everybody what they need while it lasts: small wishes are met,
// the large ones divide the rest evenly.
func share(need []int, limit int) []int {
	order, out := make([]int, len(need)), make([]int, len(need))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(need[a], need[b]) })
	for k, i := range order {
		out[i] = min(need[i], max(limit/(len(order)-k), 1))
		limit = max(limit-out[i], 0)
	}
	return out
}

// meeting describes one host. hits are sorted by address, so every peer is a
// run of them.
func (s *Set) meeting(hits []meet, peers, room, limit int) Meeting {
	items, from := make([]item, 0, peers), make([]int, 0, peers+1)
	stats := map[portKey]*portStat{}
	host := item{host: hits[0].host, ip: s.Hosts[hits[0].host].IP()}
	for i := 0; i < len(hits); {
		it := item{seen: true, host: hits[i].peer, ip: s.Hosts[hits[i].peer].IP()}
		from = append(from, i)
		for k := i; i < len(hits) && hits[i].peer == hits[k].peer; i++ {
			a, p := &s.Access[hits[i].at], hits[i].p
			it.bytes += p.up + p.dn
			it.conns += p.conns
			key := portKey{a.Port, a.Proto}
			x := stats[key]
			if x == nil {
				x = &portStat{key: key}
				stats[key] = x
			}
			x.add(a, p)
		}
		it.weight = weigh(it.bytes, it.conns, int(s.serves[it.host]))
		host.bytes += it.bytes
		host.conns += it.conns
		items = append(items, it)
	}
	from = append(from, len(hits))
	at, ports := placePorts(stats, limit)
	m := Meeting{Host: s.node(&cluster{kind: "host", members: []item{host}}), Total: len(items), Ports: ports, Nets: []Node{}, IPs: make([]IP, 0, min(room, len(items)))}

	// how many different addresses came to each port, drawn or not
	last := make([]int, len(ports))
	for i := range ports {
		ports[i].Sources, last[i] = 0, -1
	}
	for i := range items {
		for _, h := range hits[from[i]:from[i+1]] {
			a := &s.Access[h.at]
			if p := at[portKey{a.Port, a.Proto}]; last[p] != i {
				last[p] = i
				ports[p].Sources++
			}
		}
	}

	keep := make([]bool, len(items))
	if len(items) <= room {
		for i := range keep {
			keep[i] = true
		}
	} else {
		for _, i := range ranked(items, func(x *item) (uint64, uint64) { return x.bytes, x.conns })[:room] {
			keep[i] = true
		}
	}
	chosen := make([]item, 0, min(room, len(items)))
	for i := range items {
		if keep[i] {
			chosen = append(chosen, items[i])
		}
	}
	netOf := map[uint32]int{}
	for i, c := range s.boxes(chosen) {
		m.Nets = append(m.Nets, s.node(&c))
		for _, x := range c.members {
			netOf[x.host] = i
		}
	}
	slices_ := max(s.Slices, 1)
	for i := range items {
		if !keep[i] {
			continue
		}
		h := items[i].host
		x := IP{Addr: s.Hosts[h].String(), Name: s.label[h], Own: s.Names.Host(items[i].ip) != "", Net: -1}
		x.Here = x.Addr == s.Meta.CapturedOn
		if n, ok := netOf[h]; ok {
			x.Net = n
		}
		var act [actSteps]float64
		for _, h := range hits[from[i]:from[i+1]] {
			a := &s.Access[h.at]
			p := at[portKey{a.Port, a.Proto}]
			k := slices.IndexFunc(x.Uses, func(u Use) bool { return u.Port == p })
			if k < 0 {
				k = len(x.Uses)
				x.Uses = append(x.Uses, Use{Port: p, Status: "silent"})
			}
			u := &x.Uses[k]
			u.Conns += h.p.conns
			u.Up += h.p.up
			u.Dn += h.p.dn
			u.Count++
			switch a.Status() {
			case engine.OK:
				u.Status = "open"
			case engine.Refused:
				if u.Status == "silent" {
					u.Status = "refused"
				}
			}
			for j := range a.Series {
				b := &a.Series[j]
				act[int(uint64(b.I)*actSteps/uint64(slices_))] += float64(b.Up + b.Dn + 1)
			}
		}
		slices.SortFunc(x.Uses, func(a, b Use) int { return cmp.Compare(a.Port, b.Port) })
		x.Act = digits(act[:])
		m.IPs = append(m.IPs, x)
	}
	return m
}

// boxes finds the networks that the addresses come from, the largest first. A
// network gets a box when it holds enough of them; what is left over is tried
// again one level higher, so that hundreds of scattered addresses end up in
// one box and an office of thirty keeps its own. Whoever is in no box stands
// alone.
func (s *Set) boxes(items []item) []cluster {
	var out []cluster
	enough := max(4, (len(items)+39)/40)
	left := items
	take := func(least int, kind string, key func(ip netip.Addr) (netip.Prefix, bool)) {
		at, rest := map[netip.Prefix][]item{}, left[:0:0]
		for _, x := range left {
			if p, ok := key(x.ip); ok {
				at[p] = append(at[p], x)
			}
		}
		for p, m := range at {
			if len(m) >= least {
				part := slices.ContainsFunc(out, func(c cluster) bool {
					return c.kind == "net" && p.Bits() < c.prefix.Bits() && p.Contains(c.prefix.Addr())
				})
				out = append(out, cluster{kind: kind, prefix: p, name: s.Names.NetName(p), members: m, partial: part})
			}
		}
		for _, x := range left {
			if p, ok := key(x.ip); !ok || len(at[p]) < least {
				rest = append(rest, x)
			}
		}
		left = rest
	}
	level := func(public bool, v4, v6 int) func(ip netip.Addr) (netip.Prefix, bool) {
		return func(ip netip.Addr) (netip.Prefix, bool) {
			if IsMulticast(ip) || engine.Public(ip) != public {
				return netip.Prefix{}, false
			}
			bits := v4
			if ip.Is6() {
				bits = v6
			}
			p, err := ip.Prefix(bits)
			return p, err == nil
		}
	}
	take(1, "net", func(ip netip.Addr) (netip.Prefix, bool) { p, name := s.Names.Net(ip); return p, name != "" })
	take(enough, "net", level(false, 24, 64))
	take(enough, "net", level(false, 16, 48))
	take(enough, "net", func(ip netip.Addr) (netip.Prefix, bool) { p := natural(ip); return p, p.IsValid() })
	take(fewest, "net", level(false, 24, 64))
	take(enough, "net", level(true, 24, 48))
	take(2*enough, "net", level(true, 16, 32))
	n := len(out)
	take(fewest, "internet", func(ip netip.Addr) (netip.Prefix, bool) { return netip.Prefix{}, engine.Public(ip) && !IsMulticast(ip) })
	take(fewest, "multicast", func(ip netip.Addr) (netip.Prefix, bool) { return netip.Prefix{}, IsMulticast(ip) })
	for i := n; i < len(out); i++ {
		out[i].name = ""
		out[i].partial = out[i].kind == "internet" && slices.ContainsFunc(out[:n], func(c cluster) bool { return engine.Public(c.members[0].ip) })
	}
	slices.SortStableFunc(out, func(a, b cluster) int {
		return cmp.Or(cmp.Compare(len(b.members), len(a.members)), a.first().Compare(b.first()))
	})
	return out
}

func (c *cluster) first() netip.Addr {
	low := c.members[0].ip
	for i := range c.members {
		if c.members[i].ip.Less(low) {
			low = c.members[i].ip
		}
	}
	return low
}
