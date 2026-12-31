// Package query answers questions about a finished capture: which paths match
// a filter, how to draw them when there are too many addresses, and the full
// list behind every picture.
package query

import (
	"bufio"
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Names are the user's own names for addresses and networks.
type Names struct {
	hosts map[netip.Addr]string
	nets  []namedNet
}

type namedNet struct {
	p    netip.Prefix
	name string
}

// ParseNames reads lines like "10.20.30.40 web-prod" or "10.20.4.0/24 Staff".
// Text after # is a comment.
func ParseNames(text string) (*Names, error) {
	n := &Names{hosts: map[netip.Addr]string{}}
	sc := bufio.NewScanner(strings.NewReader(text))
	for i := 1; sc.Scan(); i++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(strings.ReplaceAll(line, "=", " "))
		if line == "" {
			continue
		}
		addr, name, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("line %d: write a name after %s", i, addr)
		}
		if len([]rune(name)) > 60 {
			return nil, fmt.Errorf("line %d: the name is longer than 60 characters", i)
		}
		if ip, err := netip.ParseAddr(addr); err == nil {
			n.hosts[ip.Unmap()] = name
			continue
		}
		p, err := netip.ParsePrefix(addr)
		if err != nil {
			return nil, fmt.Errorf("line %d: %q is not an address or a network like 10.20.4.0/24", i, addr)
		}
		if p.IsSingleIP() {
			n.hosts[p.Addr().Unmap()] = name
			continue
		}
		n.nets = append(n.nets, namedNet{p.Masked(), name})
	}
	slices.SortStableFunc(n.nets, func(a, b namedNet) int { return cmp.Compare(b.p.Bits(), a.p.Bits()) })
	return n, sc.Err()
}

// Host is the user's name for an address.
func (n *Names) Host(ip netip.Addr) string {
	if n == nil {
		return ""
	}
	return n.hosts[ip]
}

// Net finds the smallest named network that holds an address.
func (n *Names) Net(ip netip.Addr) (netip.Prefix, string) {
	if n != nil {
		for _, x := range n.nets {
			if x.p.Contains(ip) {
				return x.p, x.name
			}
		}
	}
	return netip.Prefix{}, ""
}

// NetName is the user's name for exactly this network.
func (n *Names) NetName(p netip.Prefix) string {
	if n != nil {
		for _, x := range n.nets {
			if x.p == p {
				return x.name
			}
		}
	}
	return ""
}
