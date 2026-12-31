package query

import (
	"cmp"
	"slices"
)

// Diff is one path in two captures.
type Diff struct {
	Row
	Change   string `json:"diff"` // new, gone or same
	WasConns uint64 `json:"wasConns"`
	WasBytes uint64 `json:"wasBytes"`
}

// DiffSum counts the changes.
type DiffSum struct {
	New  int `json:"new"`
	Gone int `json:"gone"`
	Same int `json:"same"`
}

// Compare lists what changed from the capture before to the capture after.
// Both row lists must come from Rows with the same mode.
func Compare(before, after []Row) ([]Diff, DiffSum) {
	type key struct {
		src, dst string
		port     uint16
		proto    uint8
		tun      string
	}
	of := func(r *Row) key { return key{r.Src, r.Dst, r.Port, r.proto, r.Tunnel} }
	old := make(map[key]int, len(before))
	for i := range before {
		old[of(&before[i])] = i
	}
	var sum DiffSum
	out := make([]Diff, 0, len(after))
	for i := range after {
		d := Diff{Row: after[i], Change: "new"}
		if j, ok := old[of(&after[i])]; ok {
			d.Change, d.WasConns, d.WasBytes = "same", before[j].Conns, before[j].Up+before[j].Dn
			delete(old, of(&after[i]))
			sum.Same++
		} else {
			sum.New++
		}
		out = append(out, d)
	}
	for _, i := range old {
		r := before[i]
		d := Diff{Row: r, Change: "gone", WasConns: r.Conns, WasBytes: r.Up + r.Dn}
		d.Conns, d.Up, d.Dn, d.Pkts = 0, 0, 0, 0
		out = append(out, d)
		sum.Gone++
	}
	rank := map[string]int{"new": 0, "gone": 1, "same": 2}
	slices.SortStableFunc(out, func(a, b Diff) int {
		return cmp.Or(cmp.Compare(rank[a.Change], rank[b.Change]), cmp.Compare(b.Up+b.Dn+b.WasBytes, a.Up+a.Dn+a.WasBytes),
			a.src.Compare(b.src), a.dst.Compare(b.dst), cmp.Compare(a.Port, b.Port))
	})
	return out, sum
}
