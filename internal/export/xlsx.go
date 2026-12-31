package export

import (
	"archive/zip"
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"nakadi/internal/query"
)

// cell styles, positions in cellXfs below
const (
	stPlain = iota
	stHead
	stTitle
	stCount
	stBytes
	stTime
	stMuted
	stBad
	stHeadNum
	stPort
)

const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<numFmts count="2"><numFmt numFmtId="164" formatCode="[&gt;=1000000000]0.0,,,&quot; GB &quot;;[&gt;=1000000]0.0,,&quot; MB &quot;;0.0,&quot; KB &quot;"/><numFmt numFmtId="165" formatCode="yyyy\-mm\-dd\ hh:mm:ss"/></numFmts>
<fonts count="5"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="15"/><name val="Calibri"/></font><font><sz val="11"/><color rgb="FF5B6780"/><name val="Calibri"/></font><font><sz val="11"/><color rgb="FFB3261E"/><name val="Calibri"/></font></fonts>
<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF14255A"/><bgColor indexed="64"/></patternFill></fill></fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="10"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="3" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyAlignment="1"><alignment horizontal="right" indent="1"/></xf><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyAlignment="1"><alignment horizontal="right" indent="1"/></xf><xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="0" fontId="4" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment horizontal="right" indent="1"/></xf><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment horizontal="right" indent="1"/></xf></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>`

const maxRows = 1_048_000 // Excel stops at 1,048,576

type sheet struct {
	name string
	cols []float64
	head int // row number of the header, for the filter buttons
	body func(s *sheetWriter)
}

type sheetWriter struct {
	w    *bufio.Writer
	row  int
	col  int
	cols int
}

func (s *sheetWriter) begin() {
	s.row++
	s.col = 0
	s.w.WriteString(`<row r="` + strconv.Itoa(s.row) + `">`)
}
func (s *sheetWriter) end() { s.w.WriteString(`</row>`) }

func ref(col, row int) string {
	name := ""
	for n := col + 1; n > 0; n = (n - 1) / 26 {
		name = string(rune('A'+(n-1)%26)) + name
	}
	return name + strconv.Itoa(row)
}

func (s *sheetWriter) text(v string, style int) {
	if v != "" {
		s.w.WriteString(`<c r="` + ref(s.col, s.row) + `" t="inlineStr" s="` + strconv.Itoa(style) + `"><is><t xml:space="preserve">` + xmlText(v) + `</t></is></c>`)
	}
	s.col++
	s.cols = max(s.cols, s.col)
}

func (s *sheetWriter) num(v string, style int) {
	s.w.WriteString(`<c r="` + ref(s.col, s.row) + `" s="` + strconv.Itoa(style) + `"><v>` + v + `</v></c>`)
	s.col++
	s.cols = max(s.cols, s.col)
}
func (s *sheetWriter) count(v uint64) { s.num(strconv.FormatUint(v, 10), stCount) }
func (s *sheetWriter) bytes(v uint64) { s.num(strconv.FormatUint(v, 10), stBytes) }

// time writes a day number; Excel has no time zones, so it shows local time.
func (s *sheetWriter) time(t time.Time) {
	_, off := t.Zone()
	days := float64(t.UnixMilli()+int64(off)*1000)/86400000 + 25569
	s.num(strconv.FormatFloat(days, 'f', 9, 64), stTime)
}

func (s *sheetWriter) line(style int, vals ...string) {
	s.begin()
	for _, v := range vals {
		s.text(v, style)
	}
	s.end()
}

// heads writes column titles; those that begin with > stand above numbers.
func (s *sheetWriter) heads(vals ...string) {
	s.begin()
	for _, v := range vals {
		if n, ok := strings.CutPrefix(v, ">"); ok {
			s.text(n, stHeadNum)
		} else {
			s.text(v, stHead)
		}
	}
	s.end()
}

func xmlText(v string) string {
	b := &strings.Builder{}
	for _, r := range v {
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '"':
			b.WriteString("&quot;")
		case r < 0x20 && r != '\t' && r != '\n' || r == utf8.RuneError || r == 0xfffe || r == 0xffff:
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// XLSX writes a workbook: a summary, the full list, and for a single server
// one more sheet for every port with the addresses that use it.
func XLSX(w io.Writer, j *Job) error {
	focus := j.Focus()
	in := focus != nil && focus.Dir == "in"
	secs := j.sections()
	var sheets []sheet
	sheets = append(sheets, sheet{name: "Summary", cols: []float64{30, 18, 14, 16, 16, 34}, body: func(s *sheetWriter) {
		s.line(stTitle, j.Title())
		s.line(stMuted, "Capture", j.Capture)
		s.line(stMuted, "Time", j.spanText()+" "+j.Zone.String())
		s.line(stMuted, "Filter", j.filterText())
		s.begin()
		s.text("Sources", stMuted)
		s.count(uint64(j.Sum.Sources))
		s.end()
		s.begin()
		s.text("Connections", stMuted)
		s.count(j.Sum.Conns)
		s.end()
		s.begin()
		s.text("Traffic", stMuted)
		s.bytes(j.Sum.Up + j.Sum.Dn)
		s.end()
		if x := j.left(); x != "" {
			s.line(stMuted, "Not listed", x)
		}
		s.line(stPlain)
		s.heads("Destination", "Port", ">Sources", ">Connections", ">Traffic", "Server software")
		for _, x := range secs {
			if s.row >= maxRows {
				break
			}
			var c, b uint64
			for _, r := range x.rows {
				c += r.Conns
				b += r.Up + r.Dn
			}
			s.begin()
			s.text(both(x.name, x.dst), stPlain)
			s.text(strings.TrimSpace(x.port+" "+x.app), stPlain)
			s.count(uint64(x.sources()))
			s.count(c)
			s.bytes(b)
			s.text(x.ver, stPlain)
			s.end()
		}
	}})
	for part := 0; part == 0 || part*maxRows < len(j.Rows); part++ {
		rows := j.Rows[part*maxRows : min(len(j.Rows), (part+1)*maxRows)]
		name := "All"
		if part > 0 {
			name = "All " + strconv.Itoa(part+1)
		}
		sheets = append(sheets, sheet{name: name, head: 1, cols: []float64{22, 26, 9, 22, 26, 8, 9, 14, 10, 12, 9, 13, 13, 11, 20, 20, 34, 26, 18}, body: func(s *sheetWriter) {
			s.heads("Source", "Source name", ">Hosts", "Destination", "Destination name", ">Port", "Protocol", "Service", "Result", ">Connections", ">Failed", ">From source", ">From destination",
				">Packets", "First seen", "Last seen", "Names asked for", "Server software", "Note")
			for i := range rows {
				j.full(s, &rows[i])
			}
		}})
	}
	if in && len(secs) > 1 {
		used := map[string]bool{}
		for n, x := range secs {
			if n >= 60 || x.rows[0].Status != "open" && allFailed(x.rows) {
				continue
			}
			name := strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(x.port, "/", " ")+" "+x.app), "/", " ")
			name = strings.Map(func(r rune) rune {
				if strings.ContainsRune(`[]:*?/\`, r) {
					return ' '
				}
				return r
			}, name)
			if len(name) > 31 {
				name = name[:31]
			}
			if used[name] {
				continue
			}
			used[name] = true
			sheets = append(sheets, sheet{name: name, head: 1, cols: []float64{22, 30, 9, 13, 14, 14, 20, 20, 40}, body: func(s *sheetWriter) {
				s.heads("Source", "Name", ">Hosts", ">Connections", ">From source", ">To source", "First seen", "Last seen", "Names asked for")
				for _, r := range x.rows[:min(len(x.rows), maxRows)] {
					s.begin()
					s.text(r.Src, stPlain)
					s.text(r.SrcName, stPlain)
					s.count(uint64(max(r.SrcHosts, 1)))
					s.count(r.Conns)
					s.bytes(r.Up)
					s.bytes(r.Dn)
					s.time(j.time(r.First))
					s.time(j.time(r.Last))
					s.text(strings.Join(r.Asked, ", "), stPlain)
					s.end()
				}
			}})
		}
	}
	return workbook(w, sheets)
}

func allFailed(rows []*query.Row) bool {
	for _, r := range rows {
		if r.Status == "open" {
			return false
		}
	}
	return true
}

func (j *Job) full(s *sheetWriter, r *query.Row) {
	s.begin()
	s.text(r.Src, stPlain)
	s.text(r.SrcName, stPlain)
	s.count(uint64(max(r.SrcHosts, 1)))
	s.text(r.Dst, stPlain)
	s.text(r.DstName, stPlain)
	if r.HasPort() {
		s.num(strconv.Itoa(int(r.Port)), stPort)
	} else {
		s.text("", stPlain)
	}
	s.text(r.Proto, stPlain)
	s.text(r.App, stPlain)
	st := stPlain
	if r.Status != "open" {
		st = stBad
	}
	s.text(r.Status, st)
	s.count(r.Conns)
	s.count(r.Failed)
	s.bytes(r.Up)
	s.bytes(r.Dn)
	s.count(r.Pkts)
	s.time(j.time(r.First))
	s.time(j.time(r.Last))
	s.text(strings.Join(r.Asked, ", "), stPlain)
	s.text(r.Version, stPlain)
	s.text(note(r), stPlain)
	s.end()
}

func workbook(w io.Writer, sheets []sheet) error {
	z := zip.NewWriter(w)
	put := func(name, body string) error {
		f, err := z.Create(name)
		if err == nil {
			_, err = io.WriteString(f, body)
		}
		return err
	}
	types, rels, list := &strings.Builder{}, &strings.Builder{}, &strings.Builder{}
	var defined strings.Builder
	for i, s := range sheets {
		n := i + 1
		fmt.Fprintf(types, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, n)
		fmt.Fprintf(rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, n, n)
		fmt.Fprintf(list, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, xmlText(s.name), n, n)
	}
	const head = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"
	if err := put("[Content_Types].xml", head+`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`+types.String()+`</Types>`); err != nil {
		return err
	}
	put("_rels/.rels", head+`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`)
	put("xl/_rels/workbook.xml.rels", head+`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`+rels.String()+fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, len(sheets)+1)+`</Relationships>`)
	put("xl/styles.xml", styles)
	for i, s := range sheets {
		f, err := z.Create(fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1))
		if err != nil {
			return err
		}
		sw := &sheetWriter{w: bufio.NewWriterSize(f, 1<<16)}
		sw.w.WriteString(head + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>`)
		if s.head > 0 {
			fmt.Fprintf(sw.w, `<sheetViews><sheetView workbookViewId="0"><pane ySplit="%d" topLeftCell="A%d" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`, s.head, s.head+1)
		}
		sw.w.WriteString(`<cols>`)
		for c, width := range s.cols {
			fmt.Fprintf(sw.w, `<col min="%d" max="%d" width="%g" customWidth="1"/>`, c+1, c+1, width)
		}
		sw.w.WriteString(`</cols><sheetData>`)
		s.body(sw)
		sw.w.WriteString(`</sheetData>`)
		if s.head > 0 {
			area := ref(0, s.head) + ":" + ref(sw.cols-1, sw.row)
			sw.w.WriteString(`<autoFilter ref="` + area + `"/>`)
			abs := "$A$" + strconv.Itoa(s.head) + ":$" + strings.TrimRight(ref(sw.cols-1, 1), "1") + "$" + strconv.Itoa(sw.row)
			quoted := xmlText(strings.ReplaceAll(s.name, "'", "''"))
			fmt.Fprintf(&defined, `<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">'%s'!%s</definedName><definedName name="_xlnm.Print_Titles" localSheetId="%d">'%s'!$%d:$%d</definedName>`, i, quoted, abs, i, quoted, s.head, s.head)
		}
		sw.w.WriteString(`<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>`)
		if err := sw.w.Flush(); err != nil {
			return err
		}
	}
	names := ""
	if defined.Len() > 0 {
		names = `<definedNames>` + defined.String() + `</definedNames>`
	}
	put("xl/workbook.xml", head+`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`+list.String()+`</sheets>`+names+`</workbook>`)
	return z.Close()
}
