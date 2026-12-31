// Package pcap reads and writes tcpdump captures as a stream: classic pcap and
// pcapng, plain, gzip or bzip2. Nothing is loaded whole, so file size does not
// decide memory use.
package pcap

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	bufSize   = 4 << 20
	maxRecord = 64 << 20 // a larger length field means the file is damaged
)

// Packet is one captured frame. Data is valid until the next call to Next.
type Packet struct {
	TS    int64  // nanoseconds since the Unix epoch
	Link  uint32 // LINKTYPE_ value
	Iface uint32 // interface number inside a pcapng section
	Wire  uint32 // length on the wire; Data may be shorter (snaplen)
	Data  []byte
}

// Name is an address with a name stored in the capture itself (pcapng).
type Name struct {
	Addr []byte // 4 or 16 bytes
	Name string
}

// ErrDamaged reports a record that cannot be valid. Packets before it are good.
var ErrDamaged = errors.New("the file is damaged after this point")

type iface struct {
	link   uint32
	tsMul  uint64 // for decimal resolutions up to nanoseconds
	tsDiv  uint64 // for finer decimal resolutions
	tsBin  uint8  // for binary resolutions: 2^-tsBin seconds
	offset int64  // seconds
}

// Reader walks through the packets of one capture file.
type Reader struct {
	br      *bufio.Reader
	order   binary.ByteOrder
	ng      bool
	nano    bool
	link    uint32
	ifaces  []iface
	pending int
	big     []byte
	lastTS  int64

	Truncated bool   // the last record was cut off, usual when tcpdump was still running
	Names     []Name // from pcapng name resolution blocks
	Format    string // "pcap" or "pcapng"
}

// NewReader detects compression and format from the first bytes.
func NewReader(src io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(src, bufSize)
	for depth := 0; depth < 2; depth++ {
		h, _ := br.Peek(4)
		switch {
		case len(h) >= 2 && h[0] == 0x1f && h[1] == 0x8b:
			gz, err := gzip.NewReader(br)
			if err != nil {
				return nil, fmt.Errorf("cannot open the gzip file: %w", err)
			}
			br = bufio.NewReaderSize(gz, bufSize)
		case len(h) >= 3 && string(h[:3]) == "BZh":
			br = bufio.NewReaderSize(bzip2.NewReader(br), bufSize)
		}
	}
	h, err := br.Peek(4)
	if len(h) < 4 {
		if err == io.EOF || err == nil {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	r := &Reader{br: br}
	switch m := binary.LittleEndian.Uint32(h); m {
	case 0xa1b2c3d4, 0xa1b23c4d:
		r.order = binary.LittleEndian
		r.nano = m == 0xa1b23c4d
	case 0xd4c3b2a1, 0x4d3cb2a1:
		r.order = binary.BigEndian
		r.nano = m == 0x4d3cb2a1
	case 0x0a0d0d0a:
		r.ng = true
		r.Format = "pcapng"
		r.nano = true
		return r, nil
	default:
		return nil, notCapture(h)
	}
	r.Format = "pcap"
	var hdr [24]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, errors.New("the file ends inside its header")
	}
	r.link = r.order.Uint32(hdr[20:24]) & 0x0fffffff
	return r, nil
}

func notCapture(h []byte) error {
	switch {
	case string(h) == "PK\x03\x04":
		return errors.New("this is a zip archive: unpack it and upload the capture inside")
	case string(h) == "\x28\xb5\x2f\xfd":
		return errors.New("this file is compressed with zstd: unpack it, or use gzip")
	case string(h) == "\xfd7zX":
		return errors.New("this file is compressed with xz: unpack it, or use gzip")
	}
	text := true
	for _, c := range h {
		if c != '\n' && c != '\r' && c != '\t' && (c < 0x20 || c > 0x7e) {
			text = false
		}
	}
	if text {
		return errors.New("this is text, not a capture: write the capture with tcpdump -w file.pcap")
	}
	return errors.New("this is not a pcap or pcapng file: write the capture with tcpdump -w file.pcap")
}

// Nano reports whether timestamps are finer than microseconds.
func (r *Reader) Nano() bool { return r.nano }

// take returns the next n bytes without copying when they fit the buffer.
func (r *Reader) take(n int) ([]byte, error) {
	if n <= bufSize {
		b, err := r.br.Peek(n)
		if len(b) < n {
			return nil, cut(err)
		}
		r.pending = n
		return b, nil
	}
	if cap(r.big) < n {
		r.big = make([]byte, n)
	}
	b := r.big[:n]
	if _, err := io.ReadFull(r.br, b); err != nil {
		return nil, cut(err)
	}
	return b, nil
}

func cut(err error) error {
	if err == nil || err == io.EOF || err == io.ErrUnexpectedEOF || err == bufio.ErrBufferFull {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (r *Reader) skip() {
	if r.pending > 0 {
		r.br.Discard(r.pending)
		r.pending = 0
	}
}

// Next reads the next packet into p and returns io.EOF after the last one.
func (r *Reader) Next(p *Packet) error {
	r.skip()
	var err error
	if r.ng {
		err = r.nextNG(p)
	} else {
		err = r.nextClassic(p)
	}
	switch {
	case err == nil:
		r.lastTS = p.TS
		return nil
	case err == io.ErrUnexpectedEOF:
		r.Truncated = true
		return io.EOF
	}
	return err
}

func (r *Reader) nextClassic(p *Packet) error {
	h, err := r.br.Peek(16)
	if len(h) == 0 && (err == io.EOF || err == nil) {
		return io.EOF
	}
	if len(h) < 16 {
		return cut(err)
	}
	sec, sub := int64(r.order.Uint32(h[0:4])), int64(r.order.Uint32(h[4:8]))
	n, wire := r.order.Uint32(h[8:12]), r.order.Uint32(h[12:16])
	if n > maxRecord {
		return ErrDamaged
	}
	r.br.Discard(16)
	data, err := r.take(int(n))
	if err != nil {
		return err
	}
	if !r.nano {
		sub *= 1000
	}
	p.TS = sec*1e9 + sub
	p.Link, p.Iface, p.Wire, p.Data = r.link, 0, max(wire, n), data
	return nil
}

func (r *Reader) nextNG(p *Packet) error {
	for {
		h, err := r.br.Peek(12)
		if len(h) == 0 && (err == io.EOF || err == nil) {
			return io.EOF
		}
		if len(h) < 12 {
			return cut(err)
		}
		if binary.LittleEndian.Uint32(h[0:4]) == 0x0a0d0d0a { // new section, maybe other byte order
			switch binary.LittleEndian.Uint32(h[8:12]) {
			case 0x1a2b3c4d:
				r.order = binary.LittleEndian
			case 0x4d3c2b1a:
				r.order = binary.BigEndian
			default:
				return ErrDamaged
			}
			r.ifaces = r.ifaces[:0]
		}
		if r.order == nil {
			return ErrDamaged
		}
		typ, total := r.order.Uint32(h[0:4]), r.order.Uint32(h[4:8])
		if total < 12 || total > maxRecord {
			return ErrDamaged
		}
		total = (total + 3) &^ 3
		block, err := r.take(int(total))
		if err != nil {
			return err
		}
		body := block[8 : len(block)-4]
		ok := false
		switch typ {
		case 1:
			r.addIface(body)
		case 6: // enhanced packet
			if len(body) >= 20 {
				ok = r.packet(p, r.order.Uint32(body[0:4]), r.order.Uint32(body[4:8]), r.order.Uint32(body[8:12]),
					r.order.Uint32(body[12:16]), r.order.Uint32(body[16:20]), body[20:])
			}
		case 2: // the older packet block
			if len(body) >= 20 {
				ok = r.packet(p, uint32(r.order.Uint16(body[0:2])), r.order.Uint32(body[4:8]), r.order.Uint32(body[8:12]),
					r.order.Uint32(body[12:16]), r.order.Uint32(body[16:20]), body[20:])
			}
		case 3: // simple packet, has no time
			if len(body) >= 4 && len(r.ifaces) > 0 {
				wire := r.order.Uint32(body[0:4])
				n := min(int(wire), len(body)-4)
				p.TS, p.Link, p.Iface, p.Wire, p.Data = r.lastTS, r.ifaces[0].link, 0, wire, body[4:4+n]
				ok = true
			}
		case 4:
			r.addNames(body)
		}
		if ok {
			return nil
		}
		r.skip()
	}
}

func (r *Reader) packet(p *Packet, id, hi, lo, n, wire uint32, data []byte) bool {
	if int(id) >= len(r.ifaces) || int(n) > len(data) {
		return false
	}
	f := &r.ifaces[id]
	raw := uint64(hi)<<32 | uint64(lo)
	var ns int64
	switch {
	case f.tsBin > 0:
		sec := raw >> f.tsBin
		frac := raw & (1<<f.tsBin - 1)
		h, l := bits.Mul64(frac, 1e9)
		ns = int64(sec)*1e9 + int64(h<<(64-f.tsBin)|l>>f.tsBin)
	case f.tsDiv > 1:
		ns = int64(raw / f.tsDiv)
	default:
		ns = int64(raw * f.tsMul)
	}
	p.TS = ns + f.offset*1e9
	p.Link, p.Iface, p.Wire, p.Data = f.link, id, max(wire, n), data[:n]
	return true
}

func (r *Reader) addIface(b []byte) {
	if len(b) < 8 {
		return
	}
	f := iface{link: uint32(r.order.Uint16(b[0:2])), tsMul: 1000, tsDiv: 1}
	r.options(b[8:], func(code uint16, v []byte) {
		switch {
		case code == 9 && len(v) >= 1:
			res := v[0]
			if res&0x80 != 0 {
				f.tsBin = res & 0x7f
				if f.tsBin == 0 || f.tsBin > 63 {
					f.tsBin = 0
				}
				return
			}
			f.tsMul, f.tsDiv = 1, 1
			for i := res; i < 9; i++ {
				f.tsMul *= 10
			}
			for i := uint8(9); i < res && i < 19; i++ {
				f.tsDiv *= 10
			}
		case code == 14 && len(v) >= 8:
			f.offset = int64(r.order.Uint64(v))
		}
	})
	r.ifaces = append(r.ifaces, f)
}

func (r *Reader) options(b []byte, f func(code uint16, v []byte)) {
	for len(b) >= 4 {
		code, n := r.order.Uint16(b[0:2]), int(r.order.Uint16(b[2:4]))
		if code == 0 || 4+n > len(b) {
			return
		}
		f(code, b[4:4+n])
		b = b[min(len(b), 4+(n+3)&^3):]
	}
}

func (r *Reader) addNames(b []byte) {
	for len(b) >= 4 && len(r.Names) < 1<<16 {
		typ, n := r.order.Uint16(b[0:2]), int(r.order.Uint16(b[2:4]))
		if typ == 0 || 4+n > len(b) {
			return
		}
		v, alen := b[4:4+n], 0
		switch typ {
		case 1:
			alen = 4
		case 2:
			alen = 16
		}
		if alen > 0 && len(v) > alen {
			name := v[alen:]
			for i, c := range name {
				if c == 0 {
					name = name[:i]
					break
				}
			}
			if len(name) > 0 {
				r.Names = append(r.Names, Name{append([]byte(nil), v[:alen]...), string(name)})
			}
		}
		b = b[min(len(b), 4+(n+3)&^3):]
	}
}
