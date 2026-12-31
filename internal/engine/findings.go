package engine

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"

	"nakadi/internal/decode"
	"nakadi/internal/sniff"
)

const perKind = 25 // findings of one kind that are listed

type finder struct {
	d       *Dataset
	out     []Finding
	scanner map[uint32]bool // sources that scan; their failures are not reported again
}

// find lists what deserves a look: scans, password guessing, clear-text
// passwords, old TLS, services that do not answer, regular call-outs.
func find(d *Dataset) []Finding {
	f := &finder{d: d, scanner: map[uint32]bool{}}
	f.scans()
	f.flood()
	f.guessing()
	f.clear()
	f.deaf()
	f.regular()
	f.resent()
	slices.SortStableFunc(f.out, func(a, b Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return f.out
}

func (f *finder) name(i uint32) string { return f.d.Hosts[i].String() }

func (f *finder) add(kind string, sev Severity, title, text, query string, paths []int) {
	n := 0
	for i := range f.out {
		if f.out[i].Kind == kind {
			n++
		}
	}
	if n >= perKind {
		return
	}
	x := Finding{Kind: kind, Severity: sev, Title: title, Text: text, Query: query}
	marks := map[uint32]struct{}{}
	for _, i := range paths {
		a := &f.d.Access[i]
		if x.First == 0 || a.First < x.First {
			x.First = a.First
		}
		x.Last = max(x.Last, a.Last)
		for _, b := range a.Series {
			if b.Conns > 0 {
				marks[b.I] = struct{}{}
			}
		}
	}
	for m := range marks {
		x.Marks = append(x.Marks, m)
	}
	slices.Sort(x.Marks)
	f.out = append(f.out, x)
}

func portName(port uint16, proto uint8) string {
	if proto == decode.ProtoICMP || proto == decode.ProtoICMPv6 || port == 0 {
		return sniff.ProtoName(proto)
	}
	return strconv.Itoa(int(port)) + "/" + sniff.ProtoName(proto)
}

// Count writes a number with thousands separators.
func Count[T int | uint32 | uint64 | int64](n T) string {
	s := strconv.FormatInt(int64(n), 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func plural[T int | uint32 | uint64](n T, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return Count(uint64(n)) + " " + many
}

// Span writes a duration the way people say it.
func Span(ns int64) string {
	s := float64(ns) / 1e9
	switch {
	case s < 1:
		return "under a second"
	case s < 10:
		return strconv.FormatFloat(math.Round(s*10)/10, 'f', -1, 64) + " s"
	case s < 120:
		return strconv.Itoa(int(math.Round(s))) + " s"
	case s < 7200:
		return strconv.Itoa(int(math.Round(s/60))) + " min"
	case s < 48*3600:
		return strconv.Itoa(int(math.Round(s/3600))) + " h"
	}
	return strconv.Itoa(int(math.Round(s/86400))) + " days"
}

func (f *finder) scans() {
	type pair struct{ a, b uint32 }
	type stat struct {
		failed, opened, conns int
		first, last           int64
		paths                 []int
	}
	ports := map[pair]*stat{}
	type sweep struct {
		src   uint32
		port  uint16
		proto uint8
	}
	hosts := map[sweep]*stat{}
	note := func(s *stat, i int, a *Access) {
		if a.Status() == OK {
			s.opened++
		} else {
			s.failed++
		}
		s.conns += int(a.Conns)
		if s.first == 0 || a.First < s.first {
			s.first = a.First
		}
		s.last = max(s.last, a.Last)
		s.paths = append(s.paths, i)
	}
	for i := range f.d.Access {
		a := &f.d.Access[i]
		if a.Proto != decode.ProtoTCP && a.Proto != decode.ProtoUDP || multicast(f.d.Hosts[a.Dst].Addr) {
			continue
		}
		p := pair{a.Src, a.Dst}
		if ports[p] == nil {
			ports[p] = &stat{}
		}
		note(ports[p], i, a)
		s := sweep{a.Src, a.Port, a.Proto}
		if hosts[s] == nil {
			hosts[s] = &stat{}
		}
		note(hosts[s], i, a)
	}
	type hit struct {
		s    *stat
		p    pair
		w    sweep
		wide bool
	}
	var hits []hit
	for p, s := range ports {
		if s.failed >= 20 && s.failed > s.opened {
			hits = append(hits, hit{s: s, p: p})
		}
	}
	for w, s := range hosts {
		if s.failed >= 20 && s.failed > s.opened {
			hits = append(hits, hit{s: s, w: w, wide: true})
		}
	}
	slices.SortFunc(hits, func(x, y hit) int {
		return cmp.Or(cmp.Compare(y.s.failed, x.s.failed), cmp.Compare(x.p.a, y.p.a), cmp.Compare(x.p.b, y.p.b), cmp.Compare(x.w.src, y.w.src), cmp.Compare(x.w.port, y.w.port))
	})
	for _, h := range hits {
		s := h.s
		answered := "none answered"
		if s.opened > 0 {
			answered = Count(s.opened) + " answered"
		}
		if h.wide {
			f.scanner[h.w.src] = true
			f.add("sweep", Alert, "Network scan", fmt.Sprintf("%s tried %s on %s in %s, %s.", f.name(h.w.src), portName(h.w.port, h.w.proto),
				plural(s.failed+s.opened, "address", "addresses"), Span(s.last-s.first), answered),
				"src:"+f.name(h.w.src)+" port:"+portName(h.w.port, h.w.proto), s.paths)
			continue
		}
		f.scanner[h.p.a] = true
		f.add("scan", Alert, "Port scan", fmt.Sprintf("%s tried %s on %s in %s, %s.", f.name(h.p.a), plural(s.failed+s.opened, "port", "ports"),
			f.name(h.p.b), Span(s.last-s.first), answered), "src:"+f.name(h.p.a)+" dst:"+f.name(h.p.b), s.paths)
	}
}

type service struct {
	dst   uint32
	port  uint16
	proto uint8
}

func (f *finder) flood() {
	type stat struct {
		conns uint64
		paths []int
	}
	m := map[service]*stat{}
	for i := range f.d.Access {
		a := &f.d.Access[i]
		if a.Proto != decode.ProtoTCP || a.Silent < a.Open || f.scanner[a.Src] {
			continue
		}
		k := service{a.Dst, a.Port, a.Proto}
		if m[k] == nil {
			m[k] = &stat{}
		}
		m[k].conns += uint64(a.Silent)
		m[k].paths = append(m[k].paths, i)
	}
	for k, s := range m {
		if len(s.paths) >= 500 && s.conns >= 1000 {
			f.add("flood", Alert, "Possible SYN flood", fmt.Sprintf("%s got %s from %s that were never completed.", f.name(k.dst)+":"+strconv.Itoa(int(k.port)),
				plural(s.conns, "connection attempt", "connection attempts"), plural(len(s.paths), "address", "addresses")),
				"dst:"+f.name(k.dst)+" port:"+portName(k.port, k.proto)+" result:silent", s.paths)
		}
	}
}

func (f *finder) guessing() {
	for i := range f.d.Access {
		a := &f.d.Access[i]
		switch a.App {
		case sniff.SSH, sniff.RDP, sniff.Telnet, sniff.FTP, sniff.VNC:
		default:
			continue
		}
		if a.Open < 12 || f.scanner[a.Src] && a.Open < 20 {
			continue
		}
		per, gap := a.Bytes()/uint64(a.Open), (a.Last-a.First)/int64(a.Open)
		if per > 14_000 || per < 700 || gap > 30e9 {
			continue
		}
		f.add("guess", Alert, "Password guessing", fmt.Sprintf("%s opened %s short %s sessions on %s in %s.", f.name(a.Src), Count(a.Open), a.App.Name(), f.name(a.Dst), Span(a.Last-a.First)),
			"src:"+f.name(a.Src)+" dst:"+f.name(a.Dst)+" port:"+portName(a.Port, a.Proto), []int{i})
	}
}

func (f *finder) clear() {
	type key struct {
		service
		weak sniff.Weak
	}
	type stat struct {
		srcs  map[uint32]struct{}
		paths []int
	}
	m := map[key]*stat{}
	var order []key
	for i := range f.d.Access {
		a := &f.d.Access[i]
		for w := sniff.Weak(1); w <= sniff.WeakSNMP; w <<= 1 {
			if a.Weak&w == 0 {
				continue
			}
			k := key{service{a.Dst, a.Port, a.Proto}, w}
			if m[k] == nil {
				m[k] = &stat{srcs: map[uint32]struct{}{}}
				order = append(order, k)
			}
			m[k].srcs[a.Src] = struct{}{}
			m[k].paths = append(m[k].paths, i)
		}
	}
	for _, k := range order {
		s := m[k]
		at := f.name(k.dst) + ", port " + portName(k.port, k.proto)
		from := "from " + plural(len(s.srcs), "source", "sources")
		q := "dst:" + f.name(k.dst) + " port:" + portName(k.port, k.proto)
		switch k.weak {
		case sniff.WeakHTTPBasic:
			f.add("clear", Warning, "Password without encryption", "HTTP Basic logins reach "+at+" in clear text "+from+".", q, s.paths)
		case sniff.WeakLogin:
			f.add("clear", Warning, "Password without encryption", "Logins reach "+at+" in clear text "+from+".", q, s.paths)
		case sniff.WeakTelnet:
			f.add("clear", Warning, "Telnet session", "Everything typed, passwords too, reaches "+at+" in clear text "+from+".", q, s.paths)
		case sniff.WeakLDAP:
			f.add("clear", Warning, "Password without encryption", "LDAP simple bind reaches "+at+" in clear text "+from+".", q, s.paths)
		case sniff.WeakTLS:
			f.add("tls", Warning, "Outdated TLS", at+" still agrees to TLS older than 1.2, "+from+".", q, s.paths)
		case sniff.WeakSNMP:
			f.add("snmp", Notice, "SNMP without encryption", "SNMP v1 or v2c is used on "+at+", "+from+". The community string is readable.", q, s.paths)
		}
	}
}

// deaf reports ports where nobody ever got an answer.
func (f *finder) deaf() {
	type stat struct {
		srcs            map[uint32]struct{}
		refused, silent uint64
		open            bool
		paths           []int
	}
	m := map[service]*stat{}
	var order []service
	for i := range f.d.Access {
		a := &f.d.Access[i]
		if a.Proto != decode.ProtoTCP {
			continue
		}
		k := service{a.Dst, a.Port, a.Proto}
		s := m[k]
		if s == nil {
			s = &stat{srcs: map[uint32]struct{}{}}
			m[k] = s
			order = append(order, k)
		}
		if a.Open > 0 {
			s.open = true
			continue
		}
		if f.scanner[a.Src] {
			continue
		}
		s.srcs[a.Src] = struct{}{}
		s.refused += uint64(a.Refused)
		s.silent += uint64(a.Silent)
		s.paths = append(s.paths, i)
	}
	slices.SortStableFunc(order, func(x, y service) int {
		return cmp.Compare(m[y].refused+m[y].silent, m[x].refused+m[x].silent)
	})
	for _, k := range order {
		s := m[k]
		n := s.refused + s.silent
		if s.open || n < 3 || len(s.paths) >= 500 {
			continue
		}
		where := f.name(k.dst) + ", port " + portName(k.port, k.proto)
		text := fmt.Sprintf("%s got no answer from %s, %s.", plural(n, "attempt", "attempts"), where, "from "+plural(len(s.srcs), "source", "sources"))
		title := "No answer"
		if s.refused >= s.silent {
			title = "Refused"
			text = fmt.Sprintf("%s refused %s from %s.", where, plural(n, "attempt", "attempts"), plural(len(s.srcs), "source", "sources"))
		}
		f.add("deaf", Notice, title, text, "dst:"+f.name(k.dst)+" port:"+portName(k.port, k.proto), s.paths)
	}
}

// Public reports whether an address belongs to the internet.
func Public(ip netip.Addr) bool {
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !shared.Contains(ip)
}

var shared = netip.MustParsePrefix("100.64.0.0/10")

// regular reports calls to the internet that repeat like a clock.
func (f *finder) regular() {
	c := f.d.Conns
	for i := 0; i < len(c); {
		j := i
		for j < len(c) && c[j].Access == c[i].Access {
			j++
		}
		run := c[i:j]
		i = j
		if len(run) < 8 || len(run) > 5000 {
			continue
		}
		a := &f.d.Access[run[0].Access]
		if !Public(f.d.Hosts[a.Dst].IP()) || a.App == sniff.NTP || a.App == sniff.DNS {
			continue
		}
		gaps := make([]float64, 0, len(run)-1)
		for k := 1; k < len(run); k++ {
			gaps = append(gaps, float64(run[k].First-run[k-1].First))
		}
		slices.Sort(gaps)
		med := gaps[len(gaps)/2]
		if med < 2e9 {
			continue
		}
		near := 0
		for _, g := range gaps {
			if math.Abs(g-med) <= .12*med {
				near++
			}
		}
		if float64(near) < .8*float64(len(gaps)) {
			continue
		}
		f.add("regular", Notice, "Regular call-out", fmt.Sprintf("%s connects to %s, port %s every %s, %s so far. A timer or an update check does this, and so does malware.",
			f.name(a.Src), f.name(a.Dst), portName(a.Port, a.Proto), Span(int64(med)), plural(len(run), "time", "times")),
			"src:"+f.name(a.Src)+" dst:"+f.name(a.Dst)+" port:"+portName(a.Port, a.Proto), []int{int(run[0].Access)})
	}
}

func (f *finder) resent() {
	for i := range f.d.Access {
		a := &f.d.Access[i]
		n := a.PktsUp + a.PktsDn
		if a.Retrans < 50 || uint64(a.Retrans)*100 < 3*n {
			continue
		}
		f.add("resent", Notice, "Packets sent again", fmt.Sprintf("%d%% of packets between %s and %s, port %s were repeats: the link loses packets or is overloaded.",
			int(math.Round(100*float64(a.Retrans)/float64(n))), f.name(a.Src), f.name(a.Dst), portName(a.Port, a.Proto)),
			"src:"+f.name(a.Src)+" dst:"+f.name(a.Dst)+" port:"+portName(a.Port, a.Proto), []int{i})
	}
}
