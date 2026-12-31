package query

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"nakadi/internal/decode"
	"nakadi/internal/engine"
	"nakadi/internal/sniff"
)

// Set is a capture together with the names to show for it.
type Set struct {
	*engine.Dataset
	Names *Names
	label []string // cached host labels
	alive map[service]struct{}
	// how many paths of each host got an answer: 0 means it serves nothing
	serves []int32
}

type service struct {
	dst   uint32
	port  uint16
	proto uint8
}

// NewSet prepares a capture for questions.
func NewSet(d *engine.Dataset, n *Names) *Set {
	s := &Set{Dataset: d, Names: n, label: make([]string, len(d.Hosts)), alive: map[service]struct{}{}, serves: make([]int32, len(d.Hosts))}
	for i := range d.Access {
		if a := &d.Access[i]; a.Open > 0 {
			s.alive[service{a.Dst, a.Port, a.Proto}] = struct{}{}
			s.serves[a.Dst]++
		}
	}
	for i := range d.Hosts {
		h := &d.Hosts[i]
		if v := n.Host(h.IP()); v != "" {
			s.label[i] = v
		} else {
			s.label[i] = h.Name
		}
	}
	return s
}

// Answers tells whether the port behind a path answered anybody at all.
func (s *Set) Answers(a *engine.Access) bool {
	_, ok := s.alive[service{a.Dst, a.Port, a.Proto}]
	return ok
}

// Label is the name of a host, empty when nobody named it.
func (s *Set) Label(i uint32) string { return s.label[i] }

type portTerm struct {
	lo, hi uint16
	proto  uint8 // 0 means any
	bare   bool  // a protocol without ports, like icmp
}

// Range is a part of the capture, in time slices; To is exclusive. The zero
// value means all of it.
type Range struct{ From, To uint32 }

// All reports whether the range covers everything.
func (r Range) All() bool { return r.To == 0 }

// Filter is a parsed question.
type Filter struct {
	Text      string
	Range     Range
	set       *Set
	src, dst  []bool // by host position, nil when any host fits
	host      []bool
	ports     []portTerm
	notPorts  []portTerm
	protos    []uint8
	notProtos []uint8
	apps      []sniff.App
	notApps   []sniff.App
	results   [3]bool
	anyResult bool
	words     []string
	names     []string
	// one address, when the filter singles one out
	oneSrc, oneDst int
}

// Parse reads a filter such as
//
//	dst:10.20.30.40 port:443,8443 src:172.16.0.0/16 -src:172.16.0.9
//
// Values separated by commas, and repeated keys, mean "or". A minus excludes.
func (s *Set) Parse(text string, r Range) (*Filter, error) {
	f := &Filter{Text: strings.Join(strings.Fields(text), " "), Range: r, set: s, anyResult: true, oneSrc: -1, oneDst: -1}
	type cond struct {
		vals []string
		neg  bool
	}
	addr := map[string][]cond{}
	for _, tok := range strings.Fields(text) {
		neg := len(tok) > 1 && (tok[0] == '-' || tok[0] == '!')
		if neg {
			tok = tok[1:]
		}
		key, val, ok := strings.Cut(tok, ":")
		key = strings.ToLower(key)
		if ok {
			switch key {
			case "src", "from", "source":
				key = "src"
			case "dst", "to", "destination":
				key = "dst"
			case "host", "ip", "net":
				key = "host"
			case "port", "proto", "app", "service", "name", "result":
			default:
				ok = false // an IPv6 address, or a word with a colon
			}
		}
		if !ok {
			key, val = "", tok
			if _, err := netip.ParseAddr(tok); err == nil {
				key = "host"
			} else if _, err := netip.ParsePrefix(tok); err == nil {
				key = "host"
			} else if _, err := strconv.ParseUint(tok, 10, 16); err == nil {
				key = "port"
			}
		}
		if key != "" && val == "" {
			return nil, fmt.Errorf("write a value after %s:", key)
		}
		vals := strings.Split(val, ",")
		switch key {
		case "src", "dst", "host":
			addr[key] = append(addr[key], cond{vals, neg})
		case "port":
			for _, v := range vals {
				p, err := parsePort(v)
				if err != nil {
					return nil, err
				}
				if neg {
					f.notPorts = append(f.notPorts, p)
				} else {
					f.ports = append(f.ports, p)
				}
			}
		case "proto":
			for _, v := range vals {
				n, ok := sniff.ProtoNumber(strings.ToLower(v))
				if !ok {
					return nil, fmt.Errorf("unknown protocol %q", v)
				}
				list := &f.protos
				if neg {
					list = &f.notProtos
				}
				*list = append(*list, n)
				if n == decode.ProtoICMP {
					*list = append(*list, decode.ProtoICMPv6)
				}
			}
		case "app", "service":
			for _, v := range vals {
				a, ok := sniff.ByName(v)
				if !ok {
					return nil, fmt.Errorf("unknown service %q", v)
				}
				if neg {
					f.notApps = append(f.notApps, a)
				} else {
					f.apps = append(f.apps, a)
				}
			}
		case "result":
			var pick [3]bool
			for _, v := range vals {
				switch strings.ToLower(v) {
				case "open", "ok", "accepted":
					pick[engine.OK] = true
				case "refused", "rst":
					pick[engine.Refused] = true
				case "silent", "none", "noreply", "no-reply":
					pick[engine.Silent] = true
				case "failed", "closed":
					pick[engine.Refused], pick[engine.Silent] = true, true
				default:
					return nil, fmt.Errorf("result can be open, refused or silent, not %q", v)
				}
			}
			if f.anyResult {
				f.anyResult = false
				if neg {
					f.results = [3]bool{true, true, true}
				}
			}
			for i, on := range pick {
				if on {
					f.results[i] = !neg
				}
			}
		case "name":
			f.names = append(f.names, strings.ToLower(val))
		default:
			f.words = append(f.words, strings.ToLower(val))
		}
	}
	for key, list := range map[string]*[]bool{"src": &f.src, "dst": &f.dst, "host": &f.host} {
		var pos []string
		for _, c := range addr[key] {
			if !c.neg {
				pos = append(pos, c.vals...)
			}
		}
		if len(addr[key]) == 0 {
			continue
		}
		ok := make([]bool, len(s.Hosts))
		if len(pos) == 0 {
			for i := range ok {
				ok[i] = true
			}
		}
		for _, v := range pos {
			m, err := s.matcher(v)
			if err != nil {
				return nil, err
			}
			for i := range ok {
				ok[i] = ok[i] || m(i)
			}
		}
		for _, c := range addr[key] {
			if !c.neg {
				continue
			}
			for _, v := range c.vals {
				m, err := s.matcher(v)
				if err != nil {
					return nil, err
				}
				for i := range ok {
					ok[i] = ok[i] && !m(i)
				}
			}
		}
		*list = ok
		if len(pos) == 1 && !strings.Contains(pos[0], "/") {
			one, n := -1, 0
			for i, y := range ok {
				if y {
					one = i
					n++
				}
			}
			if n == 1 {
				switch key {
				case "src":
					f.oneSrc = one
				case "dst":
					f.oneDst = one
				}
			}
		}
	}
	return f, nil
}

func parsePort(v string) (p portTerm, err error) {
	num, proto, has := strings.Cut(strings.ToLower(v), "/")
	if n, ok := sniff.ProtoNumber(num); ok && !has {
		return portTerm{proto: n, bare: true}, nil
	}
	if has {
		n, ok := sniff.ProtoNumber(proto)
		if !ok {
			return p, fmt.Errorf("unknown protocol %q", proto)
		}
		p.proto = n
	}
	lo, hi, ranged := strings.Cut(num, "-")
	if !ranged {
		hi = lo
	}
	a, e1 := strconv.ParseUint(lo, 10, 16)
	b, e2 := strconv.ParseUint(hi, 10, 16)
	if e1 != nil || e2 != nil || a > b {
		return p, fmt.Errorf("%q is not a port", v)
	}
	p.lo, p.hi = uint16(a), uint16(b)
	return p, nil
}

func (p portTerm) match(a *engine.Access) bool {
	if p.proto != 0 && p.proto != a.Proto {
		return false
	}
	return p.bare || a.Port >= p.lo && a.Port <= p.hi && hasPorts(a.Proto)
}

func hasPorts(proto uint8) bool {
	return proto == decode.ProtoTCP || proto == decode.ProtoUDP || proto == decode.ProtoSCTP || proto == 136
}

// IsMulticast covers multicast and broadcast.
func IsMulticast(ip netip.Addr) bool {
	return ip.IsMulticast() || ip.Is4() && ip.As4()[0] >= 240
}

// matcher understands an address, a network, a range a-b, a name, or one of
// the words internet, private and multicast.
func (s *Set) matcher(v string) (func(i int) bool, error) {
	low := strings.ToLower(v)
	switch low {
	case "":
		return nil, fmt.Errorf("an address is missing")
	case "internet", "public":
		return func(i int) bool { return engine.Public(s.Hosts[i].IP()) }, nil
	case "private", "local":
		return func(i int) bool { ip := s.Hosts[i].IP(); return !engine.Public(ip) && !IsMulticast(ip) }, nil
	case "multicast", "broadcast":
		return func(i int) bool { return IsMulticast(s.Hosts[i].IP()) }, nil
	}
	if ip, err := netip.ParseAddr(v); err == nil {
		ip = ip.Unmap()
		return func(i int) bool {
			h := &s.Hosts[i]
			return h.IP() == ip && int(h.Bits) == ip.BitLen()
		}, nil
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		p = p.Masked()
		return func(i int) bool { return p.Contains(s.Hosts[i].IP()) && int(s.Hosts[i].Bits) >= p.Bits() }, nil
	}
	if a, b, ok := strings.Cut(v, "-"); ok {
		lo, e1 := netip.ParseAddr(a)
		hi, e2 := netip.ParseAddr(b)
		if e1 == nil && e2 == nil {
			return func(i int) bool {
				ip := s.Hosts[i].IP()
				return ip.BitLen() == lo.BitLen() && ip.Compare(lo) >= 0 && ip.Compare(hi) <= 0
			}, nil
		}
	}
	if s.Names != nil {
		for _, n := range s.Names.nets {
			if strings.EqualFold(strings.ReplaceAll(n.name, " ", "_"), v) || strings.EqualFold(n.name, v) {
				p := n.p
				return func(i int) bool { return p.Contains(s.Hosts[i].IP()) }, nil
			}
		}
	}
	exact := false
	for i := range s.Hosts {
		if strings.EqualFold(s.label[i], v) {
			exact = true
			break
		}
	}
	return func(i int) bool {
		if exact {
			return strings.EqualFold(s.label[i], v)
		}
		if strings.Contains(strings.ToLower(s.label[i]), low) || strings.HasPrefix(s.Hosts[i].String(), low) {
			return true
		}
		for _, n := range s.Hosts[i].Names {
			if strings.Contains(n, low) {
				return true
			}
		}
		return false
	}, nil
}

// Match tests one access path. skipPort leaves port conditions out.
func (f *Filter) match(a *engine.Access, skipPort bool) bool {
	if f.src != nil && !f.src[a.Src] || f.dst != nil && !f.dst[a.Dst] || f.host != nil && !f.host[a.Src] && !f.host[a.Dst] {
		return false
	}
	if !f.anyResult && !f.results[a.Status()] {
		return false
	}
	if !skipPort {
		if len(f.ports) > 0 && !anyPort(f.ports, a) || anyPort(f.notPorts, a) {
			return false
		}
	}
	if len(f.protos) > 0 && !has(f.protos, a.Proto) || has(f.notProtos, a.Proto) {
		return false
	}
	if len(f.apps) > 0 && !has(f.apps, a.App) || has(f.notApps, a.App) {
		return false
	}
	for _, n := range f.names {
		if !f.named(a, n) {
			return false
		}
	}
	for _, w := range f.words {
		if !f.word(a, w) {
			return false
		}
	}
	return true
}

func anyPort(list []portTerm, a *engine.Access) bool {
	for _, p := range list {
		if p.match(a) {
			return true
		}
	}
	return false
}

func has[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (f *Filter) named(a *engine.Access, n string) bool {
	for _, v := range a.Names {
		if strings.Contains(v, n) {
			return true
		}
	}
	s := f.set
	for _, i := range [2]uint32{a.Src, a.Dst} {
		if strings.Contains(strings.ToLower(s.label[i]), n) {
			return true
		}
		for _, v := range s.Hosts[i].Names {
			if strings.Contains(v, n) {
				return true
			}
		}
	}
	return false
}

func (f *Filter) word(a *engine.Access, w string) bool {
	return f.named(a, w) || strings.Contains(strings.ToLower(a.App.Name()), w) || strings.Contains(strings.ToLower(a.Version), w) ||
		strings.HasPrefix(f.set.Hosts[a.Src].String(), w) || strings.HasPrefix(f.set.Hosts[a.Dst].String(), w) || sniff.ProtoName(a.Proto) == w
}

// part is what one path did inside the chosen time range.
type part struct {
	up, dn, pkts uint64
	conns        uint64
}

// within sums a path over the range; ok is false when it was idle there.
func (f *Filter) within(a *engine.Access) (p part, ok bool) {
	if f.Range.All() {
		return part{a.Up, a.Dn, a.PktsUp + a.PktsDn, uint64(a.Conns)}, true
	}
	for i := range a.Series {
		b := &a.Series[i]
		if b.I < f.Range.From || b.I >= f.Range.To {
			continue
		}
		p.up += b.Up
		p.dn += b.Dn
		p.pkts += uint64(b.Pkts)
		p.conns += uint64(b.Conns)
		ok = true
	}
	return
}

// Paths calls fn for every matching path.
func (f *Filter) paths(fn func(i int, a *engine.Access, p part)) {
	for i := range f.set.Access {
		a := &f.set.Access[i]
		if !f.match(a, false) {
			continue
		}
		if p, ok := f.within(a); ok {
			fn(i, a, p)
		}
	}
}

// Has reports whether path i matches; used to cut a new capture file.
func (f *Filter) Has(i int) bool {
	a := &f.set.Access[i]
	if !f.match(a, false) {
		return false
	}
	_, ok := f.within(a)
	return ok
}
