package sniff

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// Weak marks habits worth a warning.
type Weak uint16

// Weak flags.
const (
	WeakHTTPBasic Weak = 1 << iota // password in an HTTP header without TLS
	WeakLogin                      // FTP, POP3, IMAP or SMTP password without TLS
	WeakTelnet                     // a Telnet session
	WeakTLS                        // SSL 3, TLS 1.0 or TLS 1.1
	WeakLDAP                       // LDAP simple bind without TLS
	WeakSNMP                       // SNMP v1 or v2c community
)

// Hint is what one payload revealed.
type Hint struct {
	App     App
	Name    string // server name the client asked for
	Version string // software the server announced
	Weak    Weak
	More    bool // a TLS hello continues in the next segment
}

func be16(b []byte) int { return int(b[0])<<8 | int(b[1]) }

// Client examines the first bytes a client sent over TCP.
func Client(b []byte, port uint16) (h Hint) {
	if len(b) < 3 {
		return
	}
	switch {
	case b[0] == 0x16 && b[1] == 3 && b[2] <= 4:
		return clientHello(b, port)
	case b[0] == 0x80 && len(b) > 5 && b[2] == 1 && b[3] == 3: // SSLv2-style hello
		return Hint{App: tlsApp(port)}
	case bytes.HasPrefix(b, []byte("SSH-")):
		return Hint{App: SSH}
	case b[0] == 0x03 && b[1] == 0 && len(b) >= 7 && b[5] == 0xe0:
		return Hint{App: RDP}
	case b[0] == 0xff && b[1] >= 0xfb && b[1] <= 0xfe:
		return Hint{App: Telnet, Weak: WeakTelnet}
	case bytes.HasPrefix(b, []byte("PRI * HTTP/2")):
		return Hint{App: HTTP}
	case bytes.HasPrefix(b, []byte("ZBXD")):
		return Hint{App: Zabbix}
	case bytes.HasPrefix(b, []byte("AMQP")):
		return Hint{App: RabbitMQ}
	case bytes.HasPrefix(b, []byte("@RSYNCD:")):
		return Hint{App: Rsync}
	case bytes.HasPrefix(b, []byte("RFB 003")):
		return Hint{App: VNC}
	case b[0] == 0x13 && bytes.HasPrefix(b[1:], []byte("BitTorrent protocol")):
		return Hint{App: BitTorrent}
	case len(b) >= 8 && b[0] == 0 && b[4] == 0 && b[5] == 3 && b[6] == 0 && b[7] == 0:
		return Hint{App: PostgreSQL}
	case len(b) == 8 && binary.BigEndian.Uint32(b) == 8 && binary.BigEndian.Uint32(b[4:]) == 80877103:
		return Hint{App: PostgreSQL}
	case len(b) >= 8 && b[0] == 0 && (b[4] == 0xff || b[4] == 0xfe) && string(b[5:8]) == "SMB":
		return Hint{App: SMB}
	case len(b) >= 8 && b[0] == 0x12 && b[1] == 1 && be16(b[2:]) == len(b):
		return Hint{App: MSSQL}
	case len(b) >= 16 && int(binary.LittleEndian.Uint32(b)) >= 16 && int(binary.LittleEndian.Uint32(b)) < 48<<20:
		if op := binary.LittleEndian.Uint32(b[12:]); op == 2013 || op == 2004 || op == 2012 {
			return Hint{App: MongoDB}
		}
	case len(b) >= 12 && b[0] == 0x10 && bytes.Contains(b[:12], []byte("MQTT")):
		return Hint{App: MQTT}
	}
	if m, ok := httpRequest(b); ok {
		h.App = HTTP
		if m == "CONNECT" {
			h.App = HTTPProxy
		}
		h.Name = cleanHost(header(b, "host"))
		if v := header(b, "authorization"); len(v) > 6 && strings.EqualFold(v[:6], "basic ") {
			h.Weak = WeakHTTPBasic
		}
		return
	}
	switch {
	case b[0] == '*' && len(b) >= 4 && b[1] >= '1' && b[1] <= '9' && bytes.Contains(b[:min(8, len(b))], []byte("\r\n$")):
		return Hint{App: Redis}
	case bytes.Contains(b, []byte("(DESCRIPTION=")):
		return Hint{App: Oracle}
	case hasFold(b, "ehlo ") || hasFold(b, "helo "):
		return Hint{App: SMTP}
	case bytes.HasPrefix(b, []byte("INVITE sip:")) || bytes.HasPrefix(b, []byte("REGISTER sip:")) || bytes.HasPrefix(b, []byte("OPTIONS sip:")):
		return Hint{App: SIP}
	}
	if bind, simple, ok := ldap(b); ok && bind {
		h.App = LDAP
		if simple {
			h.Weak = WeakLDAP
		}
	}
	return
}

// Server examines the first bytes a server sent over TCP.
func Server(b []byte, port uint16) (h Hint) {
	if len(b) < 3 {
		return
	}
	switch {
	case b[0] == 0x16 && b[1] == 3 && b[2] <= 4:
		h.App = tlsApp(port)
		if v := serverHelloVersion(b); v != 0 && v < 0x0303 {
			h.Weak = WeakTLS
		}
		return
	case bytes.HasPrefix(b, []byte("SSH-")):
		v := line(b)
		if i := strings.Index(v[4:], "-"); i >= 0 {
			v = v[4+i+1:]
		}
		return Hint{App: SSH, Version: printable(v, 60)}
	case bytes.HasPrefix(b, []byte("HTTP/1.")):
		return Hint{App: HTTP, Version: printable(header(b, "server"), 60)}
	case bytes.HasPrefix(b, []byte("220")):
		l := strings.ToLower(line(b))
		switch {
		case strings.Contains(l, "smtp") || strings.Contains(l, "postfix") || strings.Contains(l, "mail") || port == 25 || port == 587:
			return Hint{App: SMTP}
		case strings.Contains(l, "ftp") || port == 21:
			return Hint{App: FTP}
		}
	case bytes.HasPrefix(b, []byte("+OK")) && port != 6379:
		return Hint{App: POP3}
	case bytes.HasPrefix(b, []byte("* OK")) || bytes.HasPrefix(b, []byte("* PREAUTH")):
		return Hint{App: IMAP}
	case bytes.HasPrefix(b, []byte("+PONG")) || bytes.HasPrefix(b, []byte("-NOAUTH")) || bytes.HasPrefix(b, []byte("-DENIED Redis")):
		return Hint{App: Redis}
	case bytes.HasPrefix(b, []byte("RFB 003")):
		return Hint{App: VNC}
	case bytes.HasPrefix(b, []byte("@RSYNCD:")):
		return Hint{App: Rsync}
	case bytes.HasPrefix(b, []byte("ZBXD")):
		return Hint{App: Zabbix}
	case b[0] == 0xff && b[1] >= 0xfb && b[1] <= 0xfe:
		return Hint{App: Telnet, Weak: WeakTelnet}
	case len(b) > 7 && b[3] == 0 && b[4] == 0x0a && int(b[0])|int(b[1])<<8|int(b[2])<<16 == len(b)-4:
		v := b[5:]
		if i := bytes.IndexByte(v, 0); i > 0 {
			return Hint{App: MySQL, Version: mysqlVersion(printable(string(v[:i]), 60))}
		}
	case len(b) >= 8 && b[0] == 0 && (b[4] == 0xff || b[4] == 0xfe) && string(b[5:8]) == "SMB":
		return Hint{App: SMB}
	}
	return
}

func mysqlVersion(v string) string {
	v = strings.TrimPrefix(v, "5.5.5-")
	if strings.Contains(v, "MariaDB") {
		return "MariaDB " + strings.SplitN(v, "-", 2)[0]
	}
	return "MySQL " + v
}

// Later looks at a client's following packets for passwords sent in clear.
func Later(app App, b []byte) Weak {
	switch app {
	case FTP:
		if hasFold(b, "pass ") {
			return WeakLogin
		}
	case POP3:
		if hasFold(b, "pass ") || hasFold(b, "auth plain") || hasFold(b, "auth login") {
			return WeakLogin
		}
	case SMTP:
		if hasFold(b, "auth plain") || hasFold(b, "auth login") {
			return WeakLogin
		}
	case IMAP:
		if i := bytes.IndexByte(b[:min(len(b), 40)], ' '); i > 0 && hasFold(b[i+1:], "login ") {
			return WeakLogin
		}
	case HTTP:
		if _, ok := httpRequest(b); ok {
			if v := header(b, "authorization"); len(v) > 6 && strings.EqualFold(v[:6], "basic ") {
				return WeakHTTPBasic
			}
		}
	}
	return 0
}

// Datagram examines a UDP payload.
func Datagram(b []byte, sport, dport uint16) (h Hint) {
	if len(b) == 0 {
		return
	}
	if b[0]&0xc0 == 0xc0 && len(b) >= 1200 {
		if v := binary.BigEndian.Uint32(b[1:]); v == 1 || v == 0x6b3343cf {
			return Hint{App: QUIC}
		}
	}
	switch {
	case len(b) == 148 && b[0] == 1 && b[1]|b[2]|b[3] == 0, len(b) == 92 && b[0] == 2 && b[1]|b[2]|b[3] == 0:
		return Hint{App: WireGuard}
	case len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:]) == 0x2112a442:
		return Hint{App: STUN}
	case bytes.HasPrefix(b, []byte("SIP/2.0")) || bytes.HasPrefix(b, []byte("INVITE sip:")) || bytes.HasPrefix(b, []byte("REGISTER sip:")) || bytes.HasPrefix(b, []byte("OPTIONS sip:")):
		return Hint{App: SIP}
	case (dport == 161 || dport == 162 || sport == 161) && b[0] == 0x30:
		if v, ok := snmpVersion(b); ok {
			h.App = SNMP
			if v < 2 {
				h.Weak = WeakSNMP
			}
			return
		}
	case len(b) >= 14 && b[0] == 0x38 && (dport == 1194 || sport == 1194):
		return Hint{App: OpenVPN}
	}
	return
}

func snmpVersion(b []byte) (int, bool) {
	_, n, ok := ber(b)
	if !ok || len(b) < n+3 || b[n] != 2 || b[n+1] != 1 {
		return 0, false
	}
	return int(b[n+2]), b[n+2] <= 3
}

// ber reads a tag and a length and returns the length and the header size.
func ber(b []byte) (size, head int, ok bool) {
	if len(b) < 2 {
		return
	}
	n := int(b[1])
	if n < 0x80 {
		return n, 2, true
	}
	n &= 0x7f
	if n == 0 || n > 4 || len(b) < 2+n {
		return
	}
	for _, c := range b[2 : 2+n] {
		size = size<<8 | int(c)
	}
	return size, 2 + n, true
}

func ldap(b []byte) (bind, simple, ok bool) {
	if b[0] != 0x30 {
		return
	}
	size, n, good := ber(b)
	if !good || size < 5 || len(b) < n+3 || b[n] != 2 || b[n+1] == 0 || b[n+1] > 4 {
		return
	}
	n += 2 + int(b[n+1])
	if len(b) < n+2 || b[n] != 0x60 { // BindRequest
		return
	}
	_, k, good := ber(b[n:])
	n += k
	if !good || len(b) < n+3 || b[n] != 2 || b[n+1] != 1 { // version
		return true, false, good
	}
	n += 3
	if len(b) < n+2 || b[n] != 4 { // name
		return true, false, true
	}
	size, k, good = ber(b[n:])
	named := size > 0
	n += k + size
	if !good || len(b) < n+2 {
		return true, false, true
	}
	return true, named && b[n] == 0x80 && b[n+1] > 0, true
}

var methods = []string{"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH ", "CONNECT ", "TRACE ", "PROPFIND "}

func httpRequest(b []byte) (string, bool) {
	for _, m := range methods {
		if len(b) > len(m)+1 && string(b[:len(m)]) == m && (b[len(m)] == '/' || b[len(m)] == '*' || m == "CONNECT " || b[len(m)] == 'h') {
			l := line(b)
			if strings.Contains(l, " HTTP/") || len(l) == len(b) {
				return m[:len(m)-1], true
			}
		}
	}
	return "", false
}

func line(b []byte) string {
	b = b[:min(len(b), 4096)]
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	return strings.TrimRight(string(b), "\r")
}

// header finds an HTTP header value, name in lower case.
func header(b []byte, name string) string {
	b = b[:min(len(b), 8192)]
	for i := bytes.IndexByte(b, '\n'); i >= 0 && i+1 < len(b); {
		b = b[i+1:]
		if b[0] == '\r' || b[0] == '\n' {
			return ""
		}
		if len(b) > len(name)+1 && b[len(name)] == ':' && strings.EqualFold(string(b[:len(name)]), name) {
			return strings.TrimSpace(line(b[len(name)+1:]))
		}
		i = bytes.IndexByte(b, '\n')
	}
	return ""
}

func hasFold(b []byte, s string) bool {
	return len(b) >= len(s) && strings.EqualFold(string(b[:len(s)]), s)
}

func printable(s string, limit int) string {
	out := make([]byte, 0, min(len(s), limit))
	for i := 0; i < len(s) && len(out) < limit; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			out = append(out, s[i])
		}
	}
	return string(out)
}

// cleanHost accepts a DNS name and drops a port; addresses and junk give "".
func cleanHost(s string) string {
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return CleanName(s)
}

// CleanName lower-cases a DNS name and rejects anything that is not one.
func CleanName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	letters := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c == '_':
			letters = true
		case c >= '0' && c <= '9' || c == '-' || c == '.':
		default:
			return ""
		}
	}
	if !letters || s[0] == '.' {
		return ""
	}
	return s
}

func tlsApp(port uint16) App {
	switch a := tcpPorts[port]; a {
	case SMTPS, IMAPS, POP3S, LDAPS, DoT, WinRM, Kubernetes, Kubelet, Etcd, Docker, HTTPS, RDP, MQTT, RabbitMQ, Syslog, Kafka, Elasticsearch:
		return a
	case HTTP, HTTPProxy:
		return HTTPS
	}
	return TLS
}

// clientHello reads the server name and the offered protocols.
func clientHello(b []byte, port uint16) (h Hint) {
	h.App = tlsApp(port)
	body, whole := handshake(b)
	if len(body) < 4 || body[0] != 1 {
		h.More = !whole
		return
	}
	size := int(body[1])<<16 | be16(body[2:])
	h.More = !whole && len(body) < 4+size
	p := body[4:]
	skip := func(n int) bool {
		if len(p) < n {
			p = nil
			return false
		}
		p = p[n:]
		return true
	}
	if !skip(34) || len(p) < 1 || !skip(1+int(p[0])) || len(p) < 2 || !skip(2+be16(p)) || len(p) < 1 || !skip(1+int(p[0])) || len(p) < 2 {
		return
	}
	p = p[2:]
	for len(p) >= 4 {
		typ, n := be16(p), be16(p[2:])
		p = p[4:]
		if len(p) < n {
			return
		}
		ext := p[:n]
		p = p[n:]
		switch typ {
		case 0:
			if len(ext) >= 5 && ext[2] == 0 {
				if k := be16(ext[3:]); len(ext) >= 5+k {
					h.Name = CleanName(string(ext[5 : 5+k]))
				}
			}
		case 16:
			if h.App == TLS && (bytes.Contains(ext, []byte("\x02h2")) || bytes.Contains(ext, []byte("http/1."))) {
				h.App = HTTPS
			}
		}
	}
	h.More = false
	return
}

// handshake joins the handshake records at the start of a TLS stream.
func handshake(b []byte) (body []byte, whole bool) {
	first := true
	for len(b) >= 5 && b[0] == 0x16 {
		n := be16(b[3:])
		if len(b) < 5+n {
			if first {
				return b[5:], false
			}
			return append(body, b[5:]...), false
		}
		if first {
			body = b[5 : 5+n : 5+n]
			first = false
		} else {
			body = append(body, b[5:5+n]...)
		}
		if len(body) >= 4 && len(body) >= 4+(int(body[1])<<16|be16(body[2:])) {
			return body, true
		}
		b = b[5+n:]
	}
	return body, false
}

func serverHelloVersion(b []byte) int {
	body, _ := handshake(b)
	if len(body) < 39 || body[0] != 2 {
		return 0
	}
	v := be16(body[4:])
	p := body[38:]
	n := int(p[0])
	if len(p) < 1+n+3+2 {
		return v
	}
	p = p[1+n+3+2:]
	for len(p) >= 4 {
		typ, k := be16(p), be16(p[2:])
		p = p[4:]
		if len(p) < k {
			break
		}
		if typ == 43 && k == 2 {
			return be16(p)
		}
		p = p[k:]
	}
	return v
}
