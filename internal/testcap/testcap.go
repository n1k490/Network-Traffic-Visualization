// Package testcap builds small captures for the tests.
package testcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"time"

	"nakadi/internal/pcap"
)

// TCP flags.
const (
	FIN = 1
	SYN = 2
	RST = 4
	PSH = 8
	ACK = 16
)

// Cap collects packets.
type Cap struct {
	Packets []pcap.Packet
	Now     time.Time
}

// New starts at a fixed time.
func New() *Cap { return &Cap{Now: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)} }

// Wait moves the clock.
func (c *Cap) Wait(d time.Duration) { c.Now = c.Now.Add(d) }

// Frame adds a raw frame of any link type.
func (c *Cap) Frame(link uint32, data []byte) {
	c.Packets = append(c.Packets, pcap.Packet{TS: c.Now.UnixNano(), Link: link, Wire: uint32(len(data)), Data: data})
	c.Now = c.Now.Add(time.Millisecond)
}

// IP adds an IPv4 or IPv6 packet inside an Ethernet frame.
func (c *Cap) IP(src, dst string, proto byte, payload []byte) {
	c.Frame(1, Ether(IP(src, dst, proto, payload)))
}

// Ether puts an Ethernet header in front of an IP packet.
func Ether(ip []byte) []byte {
	h := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0}
	if ip[0]>>4 == 6 {
		h[12], h[13] = 0x86, 0xdd
	}
	return append(h, ip...)
}

// IP builds a packet.
func IP(src, dst string, proto byte, payload []byte) []byte {
	a, b := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if a.Is4() {
		h := make([]byte, 20, 20+len(payload))
		h[0], h[8], h[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
		copy(h[12:], a.AsSlice())
		copy(h[16:], b.AsSlice())
		return append(h, payload...)
	}
	h := make([]byte, 40, 40+len(payload))
	h[0], h[6], h[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(h[4:], uint16(len(payload)))
	copy(h[8:], a.AsSlice())
	copy(h[24:], b.AsSlice())
	return append(h, payload...)
}

// Seg builds a TCP segment.
func Seg(sp, dp uint16, seq, ack uint32, flags byte, data []byte) []byte {
	h := make([]byte, 20, 20+len(data))
	binary.BigEndian.PutUint16(h[0:], sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint32(h[4:], seq)
	binary.BigEndian.PutUint32(h[8:], ack)
	h[12], h[13] = 0x50, flags
	return append(h, data...)
}

// Datagram builds a UDP datagram.
func Datagram(sp, dp uint16, data []byte) []byte {
	h := make([]byte, 8, 8+len(data))
	binary.BigEndian.PutUint16(h[0:], sp)
	binary.BigEndian.PutUint16(h[2:], dp)
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(data)))
	return append(h, data...)
}

// Talk adds a whole TCP connection: handshake, a request, an answer, the end.
func (c *Cap) Talk(cli string, cp uint16, srv string, sp uint16, ask, answer []byte) {
	c.IP(cli, srv, 6, Seg(cp, sp, 100, 0, SYN, nil))
	c.IP(srv, cli, 6, Seg(sp, cp, 900, 101, SYN|ACK, nil))
	c.IP(cli, srv, 6, Seg(cp, sp, 101, 901, ACK, nil))
	c.Data(cli, cp, srv, sp, ask, answer)
	a, b := uint32(101+len(ask)), uint32(901+len(answer))
	c.IP(cli, srv, 6, Seg(cp, sp, a, b, FIN|ACK, nil))
	c.IP(srv, cli, 6, Seg(sp, cp, b, a+1, FIN|ACK, nil))
}

// Data adds a request and an answer without the handshake.
func (c *Cap) Data(cli string, cp uint16, srv string, sp uint16, ask, answer []byte) {
	if len(ask) > 0 {
		c.IP(cli, srv, 6, Seg(cp, sp, 101, 901, ACK|PSH, ask))
	}
	if len(answer) > 0 {
		c.IP(srv, cli, 6, Seg(sp, cp, 901, uint32(101+len(ask)), ACK|PSH, answer))
	}
}

// Refused adds an attempt that is answered with a reset.
func (c *Cap) Refused(cli string, cp uint16, srv string, sp uint16) {
	c.IP(cli, srv, 6, Seg(cp, sp, 100, 0, SYN, nil))
	c.IP(srv, cli, 6, Seg(sp, cp, 0, 101, RST|ACK, nil))
}

// Silent adds an attempt that nobody answers.
func (c *Cap) Silent(cli string, cp uint16, srv string, sp uint16) {
	c.IP(cli, srv, 6, Seg(cp, sp, 100, 0, SYN, nil))
	c.Wait(time.Second)
	c.IP(cli, srv, 6, Seg(cp, sp, 100, 0, SYN, nil))
}

// Bytes is the capture as a file.
func (c *Cap) Bytes() []byte {
	seen, links := map[uint32]bool{}, []uint32{}
	for _, p := range c.Packets {
		if !seen[p.Link] {
			seen[p.Link] = true
			links = append(links, p.Link)
		}
	}
	var b bytes.Buffer
	w, err := pcap.NewWriter(&b, links, true)
	if err != nil {
		panic(err)
	}
	for i := range c.Packets {
		if err := w.Write(&c.Packets[i]); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return b.Bytes()
}
