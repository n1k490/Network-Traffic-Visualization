package export

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"nakadi/internal/engine"
	"nakadi/internal/query"
)

const (
	anyPublic = 25 // from so many internet addresses on, a port is meant for everybody
	byNet     = 32 // from so many private addresses on, rules are written by network
)

type rule struct {
	dst, name string
	port      uint16
	proto     string
	app       string
	from      []netip.Prefix
	names     map[netip.Prefix]string
	everyone  int // internet addresses behind a rule for all
	left      []string
}

// rules turns accepted connections into the least access that would have let
// them through. Sources that scanned or guessed passwords are left out.
func (j *Job) rules() []rule {
	bad := map[string]string{}
	for _, f := range j.Set.Findings {
		if f.Kind == "scan" || f.Kind == "sweep" || f.Kind == "guess" {
			for _, t := range strings.Fields(f.Query) {
				if v, ok := strings.CutPrefix(t, "src:"); ok {
					bad[v] = strings.ToLower(f.Title)
				}
			}
		}
	}
	type src struct {
		p    netip.Prefix
		name string
	}
	by := map[string]*rule{}
	from := map[string][]src{}
	var order []string
	for i := range j.Rows {
		r := &j.Rows[i]
		if r.Status != "open" || !r.HasPort() || r.Tunnel != "" || strings.Contains(r.Dst, "/") {
			continue
		}
		k := r.Dst + "|" + r.PortText()
		x := by[k]
		if x == nil {
			x = &rule{dst: r.Dst, name: r.DstName, port: r.Port, proto: r.Proto, app: r.App, names: map[netip.Prefix]string{}}
			by[k] = x
			order = append(order, k)
		}
		if why := bad[r.Src]; why != "" {
			x.left = append(x.left, r.Src+" ("+why+")")
			continue
		}
		p, err := netip.ParsePrefix(r.Src)
		if err != nil {
			ip, err := netip.ParseAddr(r.Src)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		from[k] = append(from[k], src{p, r.SrcName})
	}
	most := byNet
	if j.Mode == query.Networks {
		most = 2
	}
	var out []rule
	for _, k := range order {
		x := by[k]
		var pub, priv []src
		for _, s := range from[k] {
			if engine.Public(s.p.Addr()) {
				pub = append(pub, s)
			} else {
				priv = append(priv, s)
			}
		}
		if len(priv) >= most {
			ips := make([]netip.Prefix, len(priv))
			for i := range priv {
				ips[i] = priv[i].p
			}
			names := map[netip.Prefix]string{}
			for i := range priv {
				names[priv[i].p] = priv[i].name
			}
			priv = priv[:0]
			for _, p := range j.Set.Blocks(ips, byNet) {
				name := names[p]
				if n := j.Set.Names.NetName(p); n != "" {
					name = n
				}
				priv = append(priv, src{p, name})
			}
		}
		if len(pub) >= anyPublic {
			x.everyone = len(pub)
			priv = nil // a rule for everybody covers these too
		} else {
			priv = append(priv, pub...)
		}
		for _, s := range priv {
			x.from = append(x.from, s.p)
			x.names[s.p] = s.name
		}
		slices.SortFunc(x.from, func(a, b netip.Prefix) int {
			return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
		})
		x.from = slices.Compact(x.from)
		slices.Sort(x.left)
		x.left = slices.Compact(x.left)
		out = append(out, *x)
	}
	slices.SortStableFunc(out, func(a, b rule) int {
		return cmp.Or(cmp.Compare(a.dst, b.dst), cmp.Compare(a.port, b.port), cmp.Compare(a.proto, b.proto))
	})
	return out
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func (j *Job) preamble(b *strings.Builder) {
	fmt.Fprintf(b, "# %s\n# Seen in %s, %s\n# Filter: %s\n#\n", clean(j.Title()), clean(j.Capture), j.spanText(), clean(j.filterText()))
	b.WriteString("# These rules allow what was captured and nothing else. A client that was quiet\n# during the capture is missing here, so read them before you use them and keep\n# a second session open while you try them.\n")
}

func plain(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func (r *rule) head() string {
	s := fmt.Sprintf("# %d/%s %s", r.port, r.proto, r.app)
	return strings.TrimRight(s, " ")
}

// IPTables writes rules for the INPUT chain of one server, or for FORWARD
// when the list has several destinations.
func IPTables(w io.Writer, j *Job) error {
	rules := j.rules()
	b := &strings.Builder{}
	b.WriteString("#!/bin/sh\n")
	j.preamble(b)
	one := true
	for i := range rules {
		one = one && rules[i].dst == rules[0].dst
	}
	chain := "INPUT"
	if !one {
		chain = "FORWARD"
	}
	cmdOf := func(ip6 bool) string {
		if ip6 {
			return "ip6tables"
		}
		return "iptables"
	}
	any6 := false
	for i := range rules {
		if ip, err := netip.ParseAddr(rules[i].dst); err == nil && ip.Is6() {
			any6 = true
		}
	}
	b.WriteString("\n")
	for _, c := range []string{"iptables", "ip6tables"} {
		if c == "ip6tables" && !any6 {
			continue
		}
		if one {
			fmt.Fprintf(b, "%s -A INPUT -i lo -j ACCEPT\n", c)
		}
		fmt.Fprintf(b, "%s -A %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n", c, chain)
	}
	for i := range rules {
		r := &rules[i]
		ip, _ := netip.ParseAddr(r.dst)
		to := ""
		b.WriteString("\n" + r.head())
		if !one {
			to = " -d " + r.dst
			fmt.Fprintf(b, " on %s", clean(both(r.name, r.dst)))
		}
		b.WriteString("\n")
		for _, l := range r.left {
			fmt.Fprintf(b, "# left out: %s\n", l)
		}
		if r.everyone > 0 {
			fmt.Fprintf(b, "# used from %s internet addresses, so it is open to all\n", engine.Count(r.everyone))
			fmt.Fprintf(b, "%s -A %s -p %s%s --dport %d -m conntrack --ctstate NEW -j ACCEPT\n", cmdOf(ip.Is6()), chain, r.proto, to, r.port)
			continue
		}
		for _, p := range r.from {
			fmt.Fprintf(b, "%s -A %s -p %s -s %s%s --dport %d -m conntrack --ctstate NEW -j ACCEPT", cmdOf(ip.Is6()), chain, r.proto, plain(p), to, r.port)
			if n := clean(r.names[p]); n != "" {
				fmt.Fprintf(b, "  # %s", n)
			}
			b.WriteString("\n")
		}
	}
	if len(rules) == 0 {
		b.WriteString("\n# Nothing in this list was accepted, so there is nothing to allow.\n")
	}
	fmt.Fprintf(b, "\n# Everything else is dropped only after you remove the # from the next line.\n# iptables -A %s -j DROP\n", chain)
	_, err := io.WriteString(w, b.String())
	return err
}

// NFTables writes the same rules for nft -f.
func NFTables(w io.Writer, j *Job) error {
	rules := j.rules()
	b := &strings.Builder{}
	b.WriteString("#!/usr/sbin/nft -f\n")
	j.preamble(b)
	one := true
	for i := range rules {
		one = one && rules[i].dst == rules[0].dst
	}
	hook := "input"
	if !one {
		hook = "forward"
	}
	fmt.Fprintf(b, "\ntable inet nakadi {\n\tchain %s {\n\t\ttype filter hook %s priority filter; policy accept;\n", hook, hook)
	if one {
		b.WriteString("\t\tiif lo accept\n")
	}
	b.WriteString("\t\tct state established,related accept\n")
	for i := range rules {
		r := &rules[i]
		ip, _ := netip.ParseAddr(r.dst)
		fam := "ip"
		if ip.Is6() {
			fam = "ip6"
		}
		to := ""
		b.WriteString("\n\t\t" + r.head())
		if !one {
			to = fam + " daddr " + r.dst + " "
			fmt.Fprintf(b, " on %s", clean(both(r.name, r.dst)))
		}
		b.WriteString("\n")
		for _, l := range r.left {
			fmt.Fprintf(b, "\t\t# left out: %s\n", l)
		}
		if r.everyone > 0 {
			fmt.Fprintf(b, "\t\t# used from %s internet addresses, so it is open to all\n\t\t%s%s dport %d ct state new accept\n", engine.Count(r.everyone), to, r.proto, r.port)
			continue
		}
		if len(r.from) == 0 {
			continue
		}
		var list []string
		for _, p := range r.from {
			list = append(list, plain(p))
		}
		fmt.Fprintf(b, "\t\t%s%s saddr { %s } %s dport %d ct state new accept\n", to, fam, strings.Join(list, ", "), r.proto, r.port)
	}
	b.WriteString("\n\t\t# Everything else is dropped only after you remove the # from the next line.\n\t\t# drop\n\t}\n}\n")
	_, err := io.WriteString(w, b.String())
	return err
}
