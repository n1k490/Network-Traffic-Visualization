package export

import (
	"encoding/base64"
	"html/template"
	"io"
	"strings"

	"nakadi/internal/engine"
	"nakadi/internal/query"
)

const htmlRows = 5000 // more rows make a page nobody can open

var report = template.Must(template.New("report").Funcs(template.FuncMap{
	"size": Size, "count": func(n uint64) string { return engine.Count(n) }, "icount": func(n int) string { return engine.Count(n) },
	"sum": func(r *query.Row) uint64 { return r.Up + r.Dn }, "join": func(s []string) string { return strings.Join(s, ", ") }, "both": both, "note": note, "srcnote": srcNote,
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Title}}</title>
<style>
body{margin:0;background:#fff;color:#131c2e;font:15px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:1080px;margin:0 auto;padding:36px 28px 60px}
h1{font-size:28px;line-height:1.2;margin:0 0 6px}h2{font-size:19px;margin:34px 0 2px}
p{margin:0 0 4px;color:#4a566e}.sum{margin:18px 0 4px;font-size:16px;color:#131c2e}
img{display:block;width:100%;margin:22px 0;border-radius:4px}
table{border-collapse:collapse;width:100%;margin-top:8px;font-variant-numeric:tabular-nums}
th{text-align:left;font-weight:600;border-bottom:2px solid #131c2e;padding:6px 10px 6px 0}
td{border-bottom:1px solid #dde3ec;padding:5px 10px 5px 0;vertical-align:top;overflow-wrap:anywhere}
.n{text-align:right;white-space:nowrap;padding-right:26px}.m{color:#4a566e}.bad{color:#b3261e}
@media print{main{padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
</style></head><body><main>
<h1>{{.Title}}</h1>
<p>{{.Capture}}, {{.Span}}</p>
<p>Filter: {{.Filter}}</p>
<p class="sum">{{icount .Sum.Sources}} sources, {{count .Sum.Conns}} connections, {{size .Traffic}}</p>
{{with .Missing}}<p>{{.}}.</p>{{end}}
{{with .Picture}}<img src="{{.}}" alt="Picture of the connections listed below">{{end}}
{{range .Sections}}<h2>{{both .Name .Dst}}, port {{.Port}} {{.App}}</h2>
{{with .Ver}}<p>{{.}}</p>{{end}}
<table><thead><tr><th scope="col">Source</th><th scope="col">Name</th><th scope="col" class="n">Connections</th><th scope="col" class="n">Traffic</th><th scope="col">First seen</th><th scope="col">Last seen</th><th scope="col">Asked for</th></tr></thead><tbody>
{{range .Rows}}<tr><td>{{.Src}}{{if ne .Status "open"}} <span class="bad">{{.Status}}</span>{{end}}{{with .Note}} <span class="m">{{.}}</span>{{end}}</td><td class="m">{{.Name}}</td><td class="n">{{count .Conns}}</td><td class="n">{{size .Bytes}}</td><td class="m">{{.First}}</td><td class="m">{{.Last}}</td><td class="m">{{join .Asked}}</td></tr>
{{end}}</tbody></table>
{{end}}{{if .Left}}<p>{{icount .Left}} more rows are not shown here. The Excel and CSV exports hold all of them.</p>{{end}}
</main></body></html>
`))

type htmlRow struct {
	Src, Name, Status, Note, First, Last string
	Conns, Bytes                         uint64
	Asked                                []string
}

type htmlSection struct {
	Dst, Name, Port, App, Ver string
	Rows                      []htmlRow
}

// HTML writes a report that opens in any browser and prints well.
func HTML(w io.Writer, j *Job) error {
	day := "15:04:05"
	if a, b := j.span(); a.Format("2006-01-02") != b.Format("2006-01-02") {
		day = "2006-01-02 15:04:05"
	}
	var secs []htmlSection
	n := 0
	for _, s := range j.sections() {
		if n >= htmlRows {
			break
		}
		x := htmlSection{Dst: s.dst, Name: s.name, Port: s.port, App: s.app, Ver: s.ver}
		for _, r := range s.rows {
			if n >= htmlRows {
				break
			}
			n++
			x.Rows = append(x.Rows, htmlRow{r.Src, srcNote(r), r.Status, note(r), j.time(r.First).Format(day), j.time(r.Last).Format(day), r.Conns, r.Up + r.Dn, r.Asked})
		}
		secs = append(secs, x)
	}
	pic := template.URL("")
	if len(j.Picture) > 0 {
		pic = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(j.Picture))
	}
	return report.Execute(w, map[string]any{"Title": j.Title(), "Capture": j.Capture, "Span": j.spanText(), "Filter": j.filterText(), "Sum": j.Sum,
		"Traffic": j.Sum.Up + j.Sum.Dn, "Picture": pic, "Sections": secs, "Missing": j.left(), "Left": len(j.Rows) - n})
}
