// Package export writes what the filter shows into files.
package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"nakadi/internal/engine"
	"nakadi/internal/query"
)

// Job is one export: a filtered list with its context.
type Job struct {
	Set     *query.Set
	Filter  *query.Filter
	Rows    []query.Row
	Sum     query.Sum
	Capture string // name of the capture
	Mode    string // query.Single or query.Networks
	Zone    *time.Location
	Picture []byte // PNG for the HTML report, may be empty

	focus   *query.Focus
	focused bool
}

// Format describes one kind of file.
type Format struct {
	Ext, Type string
	Write     func(w io.Writer, j *Job) error
}

// Formats by name. The pcap export is separate because it needs the original.
var Formats = map[string]Format{
	"csv":      {"csv", "text/csv; charset=utf-8", CSV},
	"xlsx":     {"xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", XLSX},
	"json":     {"json", "application/json", JSON},
	"txt":      {"txt", "text/plain; charset=utf-8", Text},
	"html":     {"html", "text/html; charset=utf-8", HTML},
	"iptables": {"sh", "text/plain; charset=utf-8", IPTables},
	"nft":      {"nft", "text/plain; charset=utf-8", NFTables},
}

func (j *Job) time(ms int64) time.Time { return time.UnixMilli(ms).In(j.Zone) }

func (j *Job) span() (from, to time.Time) {
	from, to = time.Unix(0, j.Set.Meta.First), time.Unix(0, j.Set.Meta.Last)
	if r := j.Filter.Range; !r.All() {
		a := time.Unix(0, j.Set.T0+int64(r.From)*j.Set.Width)
		b := time.Unix(0, j.Set.T0+int64(r.To)*j.Set.Width)
		if a.After(from) {
			from = a
		}
		if b.Before(to) {
			to = b
		}
	}
	return from.In(j.Zone), to.In(j.Zone)
}

func (j *Job) spanText() string {
	a, b := j.span()
	if a.Format(time.DateOnly) == b.Format(time.DateOnly) {
		return a.Format("2006-01-02 15:04:05") + " to " + b.Format("15:04:05")
	}
	return a.Format("2006-01-02 15:04:05") + " to " + b.Format("2006-01-02 15:04:05")
}

func (j *Job) filterText() string {
	if j.Filter.Text == "" {
		return "none, the whole capture"
	}
	return j.Filter.Text
}

// Title says in a few words what the list is.
func (j *Job) Title() string {
	g := j.Focus()
	switch {
	case g == nil:
		return "Who connects to whom"
	case g.Dir == "in":
		return "Who connects to " + both(g.Name, g.Addr)
	}
	return "Where " + both(g.Name, g.Addr) + " connects to"
}

func both(name, addr string) string {
	if name == "" || name == addr {
		return addr
	}
	return addr + " (" + name + ")"
}

// left says what the list does not show.
func (j *Job) left() string {
	if j.Sum.Hidden == 0 {
		return ""
	}
	return many(j.Sum.Hidden, "path", "paths") + " to ports that never answered are not listed"
}

// Focus is the single address the list is about, if there is one.
func (j *Job) Focus() *query.Focus {
	if j.focused {
		return j.focus
	}
	j.focused = true
	j.focus = j.Set.FocusOf(j.Filter)
	return j.focus
}

// Size writes bytes for people.
func Size(b uint64) string {
	v, u := float64(b), "B"
	for _, x := range []string{"KB", "MB", "GB", "TB"} {
		if v < 1000 {
			break
		}
		v, u = v/1000, x
	}
	if u == "B" || v >= 100 {
		return strconv.Itoa(int(math.Round(v))) + " " + u
	}
	return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) + " " + u
}

func note(r *query.Row) string {
	var n []string
	if r.Guessed {
		n = append(n, "direction inferred")
	}
	if r.Tunnel != "" {
		n = append(n, "inside "+r.Tunnel)
	}
	return strings.Join(n, ", ")
}

// safe stops a spreadsheet from running a name as a formula. Host names come
// from the network, so anybody may have written them.
func safe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV writes one line per path.
func CSV(w io.Writer, j *Job) error {
	c := csv.NewWriter(w)
	c.Write([]string{"source", "source_name", "source_hosts", "destination", "destination_name", "port", "protocol", "service", "result", "connections", "failed",
		"bytes_from_source", "bytes_from_destination", "packets", "first_seen", "last_seen", "names_asked_for", "server_software", "note"})
	for i := range j.Rows {
		r := &j.Rows[i]
		port, hosts := "", "1"
		if r.HasPort() {
			port = strconv.Itoa(int(r.Port))
		}
		if r.SrcHosts > 0 {
			hosts = strconv.Itoa(r.SrcHosts)
		}
		c.Write([]string{r.Src, safe(r.SrcName), hosts, r.Dst, safe(r.DstName), port, r.Proto, r.App, r.Status, strconv.FormatUint(r.Conns, 10), strconv.FormatUint(r.Failed, 10),
			strconv.FormatUint(r.Up, 10), strconv.FormatUint(r.Dn, 10), strconv.FormatUint(r.Pkts, 10), j.time(r.First).Format("2006-01-02 15:04:05.000"),
			j.time(r.Last).Format("2006-01-02 15:04:05.000"), safe(strings.Join(r.Asked, " ")), safe(r.Version), note(r)})
	}
	c.Flush()
	return c.Error()
}

// JSON writes the list with its context.
func JSON(w io.Writer, j *Job) error {
	from, to := j.span()
	e := json.NewEncoder(w)
	e.SetIndent("", " ")
	rows := j.Rows
	if rows == nil {
		rows = []query.Row{}
	}
	return e.Encode(map[string]any{
		"capture": j.Capture, "filter": j.Filter.Text, "from": from.Format(time.RFC3339Nano), "to": to.Format(time.RFC3339Nano), "totals": j.Sum, "rows": rows,
	})
}

// section is a run of rows with one destination and one port.
type section struct {
	dst, name string
	hosts     int
	port      string
	app       string
	ver       string
	rows      []*query.Row
}

func (s *section) sources() (n int) {
	for _, r := range s.rows {
		n += max(r.SrcHosts, 1)
	}
	return
}

func (j *Job) sections() []section {
	var out []section
	at := map[string]int{}
	for i := range j.Rows {
		r := &j.Rows[i]
		k := r.Dst + " " + r.PortText()
		n, ok := at[k]
		if !ok {
			n = len(out)
			at[k] = n
			out = append(out, section{dst: r.Dst, name: r.DstName, hosts: r.DstHosts, port: r.PortText(), app: r.App, ver: r.Version})
		}
		out[n].rows = append(out[n].rows, r)
		if out[n].ver == "" {
			out[n].ver = r.Version
		}
	}
	return out
}

// Text writes the list for reading and pasting, by destination and port.
func Text(w io.Writer, j *Job) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "%s\n%s, %s\nFilter: %s\n%s paths from %s sources, %s connections, %s\n", j.Title(), j.Capture, j.spanText(), j.filterText(),
		engine.Count(j.Sum.Rows), engine.Count(j.Sum.Sources), engine.Count(j.Sum.Conns), Size(j.Sum.Up+j.Sum.Dn))
	if s := j.left(); s != "" {
		b.WriteString(s + "\n")
	}
	sw, nw, dw := 15, 0, 0
	for i := range j.Rows {
		sw, nw, dw = max(sw, len(j.Rows[i].Src)), max(nw, len([]rune(srcNote(&j.Rows[i])))), max(dw, len(j.Rows[i].Dst))
	}
	nw = min(nw, 40)
	for _, s := range j.sections() {
		fmt.Fprintf(b, "\n%s  %s", both(s.name, s.dst), s.port)
		if s.app != "" {
			b.WriteString(" " + s.app)
		}
		if s.ver != "" {
			b.WriteString(", " + s.ver)
		}
		fmt.Fprintf(b, "  (%s)\n", many(s.sources(), "source", "sources"))
		for _, r := range s.rows {
			res := ""
			if r.Status != "open" {
				res = "  " + r.Status
			}
			fmt.Fprintf(b, "  %-*s -> %-*s %-9s  %-*s  %8s conn  %9s%s\n", sw, r.Src, dw, r.Dst, r.PortText(), nw, srcNote(r), engine.Count(r.Conns), Size(r.Up+r.Dn), res)
		}
		if b.Len() > 1<<20 {
			if _, err := io.WriteString(w, b.String()); err != nil {
				return err
			}
			b.Reset()
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func srcNote(r *query.Row) string {
	if r.SrcHosts > 0 {
		n := many(r.SrcHosts, "host", "hosts")
		if r.SrcName != "" {
			return r.SrcName + ", " + n
		}
		return n
	}
	return r.SrcName
}

func many(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return engine.Count(n) + " " + more
}
