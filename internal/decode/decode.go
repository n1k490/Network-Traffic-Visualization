// Package decode turns captured frames into IP endpoints: link layer, VLAN,
// IPv4 and IPv6, TCP, UDP, SCTP and ICMP, and what travels inside tunnels.
package decode

import "encoding/binary"

// IP is an address in 16 bytes; IPv4 is stored as ::ffff:a.b.c.d.
type IP [16]byte

// Is4 reports whether the address is IPv4.
func (a IP) Is4() bool {
	return a[10] == 0xff && a[11] == 0xff && a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0
}

// From4 maps an IPv4 address.
func From4(b []byte) (a IP) {
	a[10], a[11] = 0xff, 0xff
	copy(a[12:], b[:4])
	return
}

// TCP flags.
const (
	FIN = 1 << iota
	SYN
	RST
	PSH
	ACK
)

// Protocol numbers used here.
const (
	ProtoICMP   = 1
	ProtoIGMP   = 2
	ProtoIPIP   = 4
	ProtoTCP    = 6
	ProtoUDP    = 17
	Proto6in4   = 41
	ProtoGRE    = 47
	ProtoESP    = 50
	ProtoAH     = 51
	ProtoICMPv6 = 58
	ProtoSCTP   = 132
)

// Tunnel kinds.
const (
	NoTunnel = iota
	GRE
	IPIP
	VXLAN
	GENEVE
	ERSPAN
)

// TunnelName names a tunnel kind.
var TunnelName = [...]string{"", "GRE", "IP-in-IP", "VXLAN", "GENEVE", "ERSPAN"}

// Packet is one IP packet found in a frame.
type Packet struct {
	Src, Dst         IP
	SrcPort, DstPort uint16
	Proto            uint8
	Tunnel           uint8 // how the packet was wrapped, NoTunnel for the outer one
	Ports            bool  // SrcPort and DstPort are known
	Flags            uint8 // TCP
	Seq, Ack         uint32
	Size             int    // the whole IP packet, from its header
	PayloadLen       int    // from the headers, so right even when the capture was cut
	Payload          []byte // what was captured of it
	ICMPType         uint8
	ICMPCode         uint8
	ICMPID           uint16
	// ICMP errors quote the packet they complain about.
	Err            bool
	ErrSrc, ErrDst IP
	ErrSport       uint16
	ErrDport       uint16
	ErrProto       uint8
}

// Kinds of frames without an IP packet.
const (
	KindIP = iota
	KindARP
	KindLLDP
	KindSTP
	KindEncrypted
	KindOther
	KindShort
	KindUnsupported
	NumKinds
)

// KindName names the kinds.
var KindName = [...]string{"IP", "ARP", "LLDP", "STP", "encrypted Wi-Fi", "other protocols", "cut or damaged", "unsupported link type"}

type fragKey struct {
	src, dst IP
	id       uint32
	proto    uint8
}

type fragPorts struct{ sport, dport uint16 }

// Decoder keeps the small state that IP fragments need. Its results are
// overwritten by the next call.
type Decoder struct {
	P     [4]Packet
	n     int
	frags map[fragKey]fragPorts
}

// Decode parses one frame and returns the packets in it: the outer one first,
// then those inside tunnels. With none, kind says what the frame was.
func (d *Decoder) Decode(link uint32, b []byte, wire int) (pkts []Packet, kind int) {
	d.n = 0
	kind = d.link(link, b, wire)
	if d.n > 0 {
		kind = KindIP
	} else if kind == KindIP {
		kind = KindShort
	}
	return d.P[:d.n], kind
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func (d *Decoder) link(link uint32, b []byte, wire int) int {
	switch link {
	case 1:
		return d.ethernet(b, wire, NoTunnel)
	case 113: // Linux cooked, tcpdump -i any
		if len(b) < 16 {
			return KindShort
		}
		return d.ether(be16(b[14:]), b[16:], wire-16, NoTunnel)
	case 276: // Linux cooked v2
		if len(b) < 20 {
			return KindShort
		}
		return d.ether(be16(b[0:]), b[20:], wire-20, NoTunnel)
	case 101, 12, 14, 228, 229:
		return d.ip(b, wire, NoTunnel)
	case 0, 108: // BSD loopback: the address family in either byte order
		if len(b) < 4 {
			return KindShort
		}
		fam := be32(b)
		if fam > 0xffff {
			fam = binary.LittleEndian.Uint32(b)
		}
		switch fam {
		case 2, 10, 24, 28, 30:
			return d.ip(b[4:], wire-4, NoTunnel)
		}
		return KindOther
	case 9, 50: // PPP
		if len(b) >= 2 && b[0] == 0xff && b[1] == 0x03 {
			b, wire = b[2:], wire-2
		}
		return d.ppp(b, wire, NoTunnel)
	case 104: // Cisco HDLC
		if len(b) < 4 {
			return KindShort
		}
		return d.ether(be16(b[2:]), b[4:], wire-4, NoTunnel)
	case 258, 149: // PKTAP, macOS tcpdump -i pktap
		if len(b) < 108 {
			return KindShort
		}
		n, inner := int(binary.LittleEndian.Uint32(b)), binary.LittleEndian.Uint32(b[8:])
		if n < 108 || n > len(b) || inner == 258 || inner == 149 {
			return KindUnsupported
		}
		return d.link(inner, b[n:], wire-n)
	case 239: // NFLOG, tcpdump -i nflog:N
		if len(b) < 4 {
			return KindShort
		}
		fam := b[0]
		for q := b[4:]; len(q) >= 4; {
			n, typ := int(binary.LittleEndian.Uint16(q)), binary.LittleEndian.Uint16(q[2:])
			if n < 4 || n > len(q) {
				return KindShort
			}
			if typ == 9 && (fam == 2 || fam == 10) {
				return d.ip(q[4:n], n-4, NoTunnel)
			}
			q = q[min(len(q), (n+3)&^3):]
		}
		return KindOther
	case 127: // radiotap
		if len(b) < 4 {
			return KindShort
		}
		n := int(binary.LittleEndian.Uint16(b[2:]))
		if n < 8 || n > len(b) {
			return KindShort
		}
		return d.wifi(b[n:], wire-n)
	case 105:
		return d.wifi(b, wire)
	}
	return KindUnsupported
}

func (d *Decoder) ethernet(b []byte, wire int, tun uint8) int {
	if len(b) < 14 {
		return KindShort
	}
	typ := be16(b[12:])
	if typ < 0x600 { // 802.3 length: LLC follows
		if len(b) >= 17 && b[14] == 0x42 && b[15] == 0x42 {
			return KindSTP
		}
		if len(b) >= 22 && b[14] == 0xaa && b[15] == 0xaa {
			return d.ether(be16(b[20:]), b[22:], wire-22, tun)
		}
		return KindOther
	}
	return d.ether(typ, b[14:], wire-14, tun)
}

func (d *Decoder) ether(typ uint16, b []byte, wire int, tun uint8) int {
	for i := 0; i < 8; i++ {
		switch typ {
		case 0x0800, 0x86dd:
			return d.ip(b, wire, tun)
		case 0x8100, 0x88a8, 0x9100, 0x9200:
			if len(b) < 4 {
				return KindShort
			}
			typ, b, wire = be16(b[2:]), b[4:], wire-4
			if typ < 0x600 {
				return KindOther
			}
			continue
		case 0x8847, 0x8848: // MPLS
			for {
				if len(b) < 4 {
					return KindShort
				}
				last := b[2]&1 != 0
				b, wire = b[4:], wire-4
				if last {
					break
				}
			}
			return d.ip(b, wire, tun)
		case 0x8864: // PPPoE session
			if len(b) < 6 {
				return KindShort
			}
			return d.ppp(b[6:], wire-6, tun)
		case 0x0806:
			return KindARP
		case 0x88cc:
			return KindLLDP
		case 0x6558:
			return d.ethernet(b, wire, tun)
		case 0x0004: // 802.2 LLC in cooked captures
			if len(b) >= 2 && b[0] == 0x42 && b[1] == 0x42 {
				return KindSTP
			}
			return KindOther
		}
		return KindOther
	}
	return KindOther
}

func (d *Decoder) ppp(b []byte, wire int, tun uint8) int {
	if len(b) < 2 {
		return KindShort
	}
	proto, n := be16(b), 2
	if b[0]&1 != 0 { // compressed protocol field
		proto, n = uint16(b[0]), 1
	}
	switch proto {
	case 0x0021, 0x0057:
		return d.ip(b[n:], wire-n, tun)
	case 0x0281, 0x0283:
		return d.ether(0x8847, b[n:], wire-n, tun)
	}
	return KindOther
}

func (d *Decoder) wifi(b []byte, wire int) int {
	if len(b) < 24 {
		return KindShort
	}
	if b[0]&0x0c != 0x08 || b[0]&0x40 != 0 { // not data, or data without a body
		return KindOther
	}
	if b[1]&0x40 != 0 {
		return KindEncrypted
	}
	n := 24
	if b[1]&3 == 3 {
		n += 6
	}
	if b[0]&0x80 != 0 { // QoS, and HT control when the order bit is set
		n += 2
		if b[1]&0x80 != 0 {
			n += 4
		}
	}
	if len(b) < n+8 {
		return KindShort
	}
	if b[n] == 0xaa && b[n+1] == 0xaa {
		return d.ether(be16(b[n+6:]), b[n+8:], wire-n-8, NoTunnel)
	}
	return KindOther
}

func (d *Decoder) ip(b []byte, wire int, tun uint8) int {
	if len(b) < 1 {
		return KindShort
	}
	switch b[0] >> 4 {
	case 4:
		return d.ip4(b, wire, tun)
	case 6:
		return d.ip6(b, wire, tun)
	}
	return KindShort
}

// next hands out a cleared packet, or nil when the frame is nested too deeply.
func (d *Decoder) next() *Packet {
	if d.n == len(d.P) {
		return nil
	}
	p := &d.P[d.n]
	*p = Packet{}
	d.n++
	return p
}

func (d *Decoder) ip4(b []byte, wire int, tun uint8) int {
	if len(b) < 20 {
		return KindShort
	}
	hl := int(b[0]&15) * 4
	total := int(be16(b[2:]))
	if total == 0 { // the network card cut the packet later (TSO)
		total = wire
	}
	if hl < 20 || total < hl {
		return KindShort
	}
	p := d.next()
	if p == nil {
		return KindIP
	}
	p.Src, p.Dst, p.Proto, p.Tunnel, p.Size = From4(b[12:]), From4(b[16:]), b[9], tun, total
	if len(b) > total {
		b = b[:total] // Ethernet padding
	}
	off := be16(b[6:])
	var body []byte
	if len(b) > hl {
		body = b[hl:]
	}
	d.upper(p, body, total-hl, int(off&0x1fff), off&0x2000 != 0, uint32(be16(b[4:])))
	return KindIP
}

func (d *Decoder) ip6(b []byte, wire int, tun uint8) int {
	if len(b) < 40 {
		return KindShort
	}
	p := d.next()
	if p == nil {
		return KindIP
	}
	copy(p.Src[:], b[8:24])
	copy(p.Dst[:], b[24:40])
	p.Tunnel = tun
	plen := int(be16(b[4:]))
	if plen == 0 {
		plen = max(wire-40, 0)
	}
	p.Size = 40 + plen
	next, body := b[6], b[40:]
	if len(body) > plen {
		body = body[:plen]
	}
	var fragOff int
	var more bool
	var id uint32
	for i := 0; i < 10; i++ {
		var n int
		switch next {
		case 0, 43, 60, 135:
			if len(body) < 8 {
				p.Proto = next
				return KindIP
			}
			n = int(body[1])*8 + 8
		case ProtoAH:
			if len(body) < 8 {
				p.Proto = next
				return KindIP
			}
			n = int(body[1])*4 + 8
		case 44:
			if len(body) < 8 {
				p.Proto = next
				return KindIP
			}
			v := be16(body[2:])
			fragOff, more, id, n = int(v>>3), v&1 != 0, be32(body[4:]), 8
		default:
			p.Proto = next
			d.upper(p, body, plen, fragOff, more, id)
			return KindIP
		}
		next = body[0]
		plen = max(plen-n, 0)
		body = body[min(n, len(body)):]
		if fragOff > 0 {
			p.Proto = next
			d.upper(p, body, plen, fragOff, more, id)
			return KindIP
		}
	}
	p.Proto = next
	return KindIP
}

// upper parses what the IP packet carries. size comes from the IP header.
func (d *Decoder) upper(p *Packet, b []byte, size, fragOff int, more bool, id uint32) {
	if fragOff > 0 { // only the first fragment holds the ports
		if f, ok := d.frags[fragKey{p.Src, p.Dst, id, p.Proto}]; ok {
			p.SrcPort, p.DstPort, p.Ports = f.sport, f.dport, true
		}
		p.PayloadLen = size
		return
	}
	p.PayloadLen = size
	switch p.Proto {
	case ProtoTCP:
		if len(b) < 4 {
			return
		}
		p.SrcPort, p.DstPort, p.Ports = be16(b), be16(b[2:]), true
		if len(b) < 14 {
			p.PayloadLen = 0
			break
		}
		p.Seq, p.Flags = be32(b[4:]), b[13]&0x1f
		p.Ack = be32(b[8:])
		hl := int(b[12]>>4) * 4
		if hl < 20 {
			hl = 20
		}
		p.PayloadLen = max(size-hl, 0)
		if len(b) > hl {
			p.Payload = b[hl:]
		}
	case ProtoUDP, 136:
		if len(b) < 4 {
			return
		}
		p.SrcPort, p.DstPort, p.Ports = be16(b), be16(b[2:]), true
		p.PayloadLen = max(size-8, 0)
		if len(b) > 8 {
			p.Payload = b[8:]
		}
	case ProtoSCTP:
		if len(b) < 4 {
			return
		}
		p.SrcPort, p.DstPort, p.Ports = be16(b), be16(b[2:]), true
		p.PayloadLen = max(size-12, 0)
		if len(b) > 12 {
			p.Payload = b[12:]
		}
	case ProtoICMP, ProtoICMPv6:
		d.icmp(p, b)
	case ProtoIPIP, Proto6in4:
		if !more {
			d.ip(b, size, IPIP)
		}
	case ProtoGRE:
		if !more {
			d.gre(b, size)
		}
	}
	if more && p.Ports {
		if d.frags == nil || len(d.frags) > 8192 {
			d.frags = map[fragKey]fragPorts{}
		}
		d.frags[fragKey{p.Src, p.Dst, id, p.Proto}] = fragPorts{p.SrcPort, p.DstPort}
	}
	if p.Proto == ProtoUDP && !more && len(p.Payload) > 8 {
		switch p.DstPort {
		case 4789, 8472:
			if p.Payload[0]&0x08 != 0 {
				d.ethernet(p.Payload[8:], p.PayloadLen-8, VXLAN)
			}
		case 6081:
			n := 8 + int(p.Payload[0]&0x3f)*4
			if p.Payload[0]>>6 == 0 && len(p.Payload) > n {
				d.ether(be16(p.Payload[2:]), p.Payload[n:], p.PayloadLen-n, GENEVE)
			}
		}
	}
}

func (d *Decoder) gre(b []byte, size int) {
	if len(b) < 4 || b[1]&7 != 0 { // version 1 is PPTP
		return
	}
	n, typ := 4, be16(b[2:])
	if b[0]&0x80 != 0 {
		n += 4
	}
	if b[0]&0x20 != 0 {
		n += 4
	}
	seq := b[0]&0x10 != 0
	if seq {
		n += 4
	}
	switch typ {
	case 0x88be:
		if seq {
			n += 8
		}
		if len(b) > n {
			d.ethernet(b[n:], size-n, ERSPAN)
		}
	case 0x22eb:
		n += 12
		if len(b) > n {
			d.ethernet(b[n:], size-n, ERSPAN)
		}
	default:
		if len(b) > n {
			d.ether(typ, b[n:], size-n, GRE)
		}
	}
}

func (d *Decoder) icmp(p *Packet, b []byte) {
	if len(b) < 2 {
		return
	}
	p.ICMPType, p.ICMPCode = b[0], b[1]
	if len(b) >= 6 {
		p.ICMPID = be16(b[4:])
	}
	if len(b) > 8 {
		p.Payload = b[8:]
	}
	quoted := false
	if p.Proto == ProtoICMP {
		quoted = b[0] == 3 || b[0] == 11 || b[0] == 12 || b[0] == 4
	} else {
		quoted = b[0] >= 1 && b[0] <= 4
	}
	if !quoted || len(b) < 8 {
		return
	}
	q := b[8:]
	if len(q) >= 20 && q[0]>>4 == 4 {
		hl := int(q[0]&15) * 4
		if hl < 20 || len(q) < hl+4 {
			return
		}
		p.ErrSrc, p.ErrDst, p.ErrProto = From4(q[12:]), From4(q[16:]), q[9]
		q = q[hl:]
	} else if len(q) >= 44 && q[0]>>4 == 6 {
		copy(p.ErrSrc[:], q[8:24])
		copy(p.ErrDst[:], q[24:40])
		p.ErrProto = q[6]
		q = q[40:]
	} else {
		return
	}
	switch p.ErrProto {
	case ProtoTCP, ProtoUDP, ProtoSCTP:
		p.ErrSport, p.ErrDport, p.Err = be16(q), be16(q[2:]), true
	}
}
