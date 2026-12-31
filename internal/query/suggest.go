package query

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"nakadi/internal/engine"
	"nakadi/internal/sniff"
)

// Hint is one proposal while the user types.
type Hint struct {
	Query string `json:"q"`
	Title string `json:"title"`
	Text  string `json:"text"`
	Kind  string `json:"kind"` // dst, src, port, net
}

// Suggest finds addresses, names, networks and ports that begin with or
// contain what was typed.
func (s *Set) Suggest(text string, limit int) []Hint {
	text = strings.ToLower(strings.TrimSpace(text))
	want := ""
	if k, v, ok := strings.Cut(text, ":"); ok && (k == "src" || k == "dst" || k == "port") {
		want, text = k, v
	}
	if text == "" && want == "" {
		return []Hint{}
	}
	type score struct{ in, out map[uint32]struct{} }
	peers := make(map[uint32]*score)
	type port struct {
		key  portKey
		app  sniff.App
		srcs map[uint32]struct{}
		open bool
	}
	ports := map[portKey]*port{}
	get := func(h uint32) *score {
		x := peers[h]
		if x == nil {
			x = &score{map[uint32]struct{}{}, map[uint32]struct{}{}}
			peers[h] = x
		}
		return x
	}
	for i := range s.Access {
		a := &s.Access[i]
		if a.Status() == engine.OK {
			get(a.Dst).in[a.Src] = struct{}{}
		}
		get(a.Src).out[a.Dst] = struct{}{}
		k := portKey{a.Port, a.Proto}
		p := ports[k]
		if p == nil {
			p = &port{key: k, app: a.App, srcs: map[uint32]struct{}{}}
			ports[k] = p
		}
		p.srcs[a.Src] = struct{}{}
		p.open = p.open || a.Open > 0
		if p.app == sniff.Unknown {
			p.app = a.App
		}
	}
	type ranked struct {
		Hint
		rank, size int
	}
	var out []ranked
	if want != "port" {
		for h, p := range peers {
			addr, name := s.Hosts[h].String(), s.label[h]
			rank := 0
			switch low := strings.ToLower(name); {
			case addr == text || low == text:
				rank = 4
			case strings.HasPrefix(addr, text) || strings.HasPrefix(low, text):
				rank = 2
			case strings.Contains(addr, text) || strings.Contains(low, text):
				rank = 1
			}
			if rank == 0 {
				continue
			}
			tail := ""
			if name != "" && name != addr {
				tail = name + ", "
			}
			if len(p.in) > 0 && want != "src" {
				out = append(out, ranked{Hint{"dst:" + addr, addr, tail + "reached by " + plural(len(p.in), "source"), "dst"}, rank, len(p.in)*4 + 1})
			}
			if len(p.out) > 0 && want != "dst" {
				out = append(out, ranked{Hint{"src:" + addr, addr, tail + "connects to " + plural(len(p.out), "destination"), "src"}, rank, len(p.out)})
			}
		}
		for _, n := range s.Names.nets {
			if strings.Contains(strings.ToLower(n.name), text) || strings.HasPrefix(n.p.String(), text) {
				k := cmp.Or(want, "src")
				out = append(out, ranked{Hint{k + ":" + n.p.String(), n.name, n.p.String(), "net"}, 3, 0})
			}
		}
	}
	if want == "" || want == "port" {
		for k, p := range ports {
			num, app := strconv.Itoa(int(k.port)), strings.ToLower(p.app.Name())
			rank := 0
			switch {
			case hasPorts(k.proto) && num == text || app != "" && app == text || k.String() == text:
				rank = 5
			case text != "" && hasPorts(k.proto) && strings.HasPrefix(num, text) && p.open || text != "" && strings.HasPrefix(app, text):
				rank = 2
			case text == "" && p.open:
				rank = 1
			}
			if rank > 0 {
				out = append(out, ranked{Hint{"port:" + k.String(), strings.TrimSpace(k.String() + " " + p.app.Name()), plural(len(p.srcs), "source"), "port"}, rank, len(p.srcs)})
			}
		}
	}
	slices.SortFunc(out, func(a, b ranked) int {
		return cmp.Or(cmp.Compare(b.rank, a.rank), cmp.Compare(b.size, a.size), cmp.Compare(a.Query, b.Query))
	})
	res := make([]Hint, 0, limit)
	for _, x := range out[:min(limit, len(out))] {
		res = append(res, x.Hint)
	}
	return res
}

func plural(n int, w string) string {
	if n == 1 {
		return "1 " + w
	}
	return engine.Count(n) + " " + w + "s"
}
