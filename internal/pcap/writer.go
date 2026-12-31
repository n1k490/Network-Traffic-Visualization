package pcap

import (
	"bufio"
	"encoding/binary"
	"io"
)

// Writer stores packets in a new capture. One link type gives a classic pcap;
// several give a pcapng, because the classic format holds only one.
type Writer struct {
	w      *bufio.Writer
	nano   bool
	ng     bool
	ifaces map[uint32]uint32
}

// NewWriter starts a capture. links lists every link type that will be written.
func NewWriter(w io.Writer, links []uint32, nano bool) (*Writer, error) {
	pw := &Writer{w: bufio.NewWriterSize(w, 1<<20), nano: nano, ng: len(links) > 1, ifaces: map[uint32]uint32{}}
	le := binary.LittleEndian
	if !pw.ng {
		link := uint32(1)
		if len(links) == 1 {
			link = links[0]
		}
		h := make([]byte, 24)
		le.PutUint32(h[0:], 0xa1b2c3d4)
		if nano {
			le.PutUint32(h[0:], 0xa1b23c4d)
		}
		le.PutUint16(h[4:], 2)
		le.PutUint16(h[6:], 4)
		le.PutUint32(h[16:], 262144)
		le.PutUint32(h[20:], link)
		_, err := pw.w.Write(h)
		return pw, err
	}
	shb := make([]byte, 28)
	le.PutUint32(shb[0:], 0x0a0d0d0a)
	le.PutUint32(shb[4:], 28)
	le.PutUint32(shb[8:], 0x1a2b3c4d)
	le.PutUint16(shb[12:], 1)
	for i := 16; i < 24; i++ {
		shb[i] = 0xff
	}
	le.PutUint32(shb[24:], 28)
	pw.w.Write(shb)
	for i, link := range links {
		pw.ifaces[link] = uint32(i)
		idb := make([]byte, 32)
		le.PutUint32(idb[0:], 1)
		le.PutUint32(idb[4:], 32)
		le.PutUint16(idb[8:], uint16(link))
		le.PutUint32(idb[12:], 262144)
		le.PutUint16(idb[16:], 9) // if_tsresol: nanoseconds
		le.PutUint16(idb[18:], 1)
		idb[20] = 9
		le.PutUint32(idb[28:], 32)
		if _, err := pw.w.Write(idb); err != nil {
			return nil, err
		}
	}
	return pw, nil
}

// Write appends one packet.
func (w *Writer) Write(p *Packet) error {
	le := binary.LittleEndian
	if !w.ng {
		var h [16]byte
		le.PutUint32(h[0:], uint32(p.TS/1e9))
		sub := p.TS % 1e9
		if !w.nano {
			sub /= 1000
		}
		le.PutUint32(h[4:], uint32(sub))
		le.PutUint32(h[8:], uint32(len(p.Data)))
		le.PutUint32(h[12:], p.Wire)
		w.w.Write(h[:])
		_, err := w.w.Write(p.Data)
		return err
	}
	pad := (4 - len(p.Data)%4) % 4
	total := uint32(32 + len(p.Data) + pad)
	var h [28]byte
	le.PutUint32(h[0:], 6)
	le.PutUint32(h[4:], total)
	le.PutUint32(h[8:], w.ifaces[p.Link])
	le.PutUint32(h[12:], uint32(uint64(p.TS)>>32))
	le.PutUint32(h[16:], uint32(uint64(p.TS)))
	le.PutUint32(h[20:], uint32(len(p.Data)))
	le.PutUint32(h[24:], p.Wire)
	w.w.Write(h[:])
	w.w.Write(p.Data)
	w.w.Write(make([]byte, pad))
	var tail [4]byte
	le.PutUint32(tail[:], total)
	_, err := w.w.Write(tail[:])
	return err
}

// Close flushes what is buffered. The underlying writer stays open.
func (w *Writer) Close() error { return w.w.Flush() }
