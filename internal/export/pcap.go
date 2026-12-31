package export

import (
	"io"
	"net/netip"

	"nakadi/internal/decode"
	"nakadi/internal/engine"
	"nakadi/internal/pcap"
	"nakadi/internal/query"
)

type pathKey struct {
	src, dst netip.Addr
	port     uint16
	proto    uint8
	tun      uint8
}

// PCAP copies the packets of the matching paths from the original files into a
// new capture.
func PCAP(w io.Writer, s *query.Set, f *query.Filter, open func(i int) (io.ReadCloser, error), files int) error {
	want := map[pathKey]struct{}{}
	s.Paths(f, func(_ int, a *engine.Access) {
		want[pathKey{s.Hosts[a.Src].IP(), s.Hosts[a.Dst].IP(), a.Port, a.Proto, a.Tunnel}] = struct{}{}
	})
	from, to := int64(-1<<63), int64(1<<63-1)
	if r := f.Range; !r.All() {
		from, to = s.T0+int64(r.From)*s.Width, s.T0+int64(r.To)*s.Width
	}
	var out *pcap.Writer
	var dec decode.Decoder
	for i := 0; i < files; i++ {
		err := func() error {
			src, err := open(i)
			if err != nil {
				return err
			}
			defer src.Close()
			r, err := pcap.NewReader(src)
			if err != nil {
				return err
			}
			if out == nil {
				if out, err = pcap.NewWriter(w, s.Meta.Links, r.Nano()); err != nil {
					return err
				}
			}
			var p pcap.Packet
			for {
				if err := r.Next(&p); err != nil {
					if err == io.EOF || err == pcap.ErrDamaged {
						return nil
					}
					return err
				}
				if p.TS < from || p.TS >= to {
					continue
				}
				pkts, _ := dec.Decode(p.Link, p.Data, int(p.Wire))
				for k := range pkts {
					if match(want, &pkts[k]) {
						if err := out.Write(&p); err != nil {
							return err
						}
						break
					}
				}
			}
		}()
		if err != nil {
			return err
		}
	}
	if out == nil {
		return nil
	}
	return out.Close()
}

func match(want map[pathKey]struct{}, p *decode.Packet) bool {
	src, dst := netip.AddrFrom16(p.Src).Unmap(), netip.AddrFrom16(p.Dst).Unmap()
	sp, dp := p.SrcPort, p.DstPort
	if !p.Ports {
		sp, dp = 0, 0
	}
	if _, ok := want[pathKey{src, dst, dp, p.Proto, p.Tunnel}]; ok {
		return true
	}
	if _, ok := want[pathKey{dst, src, sp, p.Proto, p.Tunnel}]; ok {
		return true
	}
	if p.Err { // an ICMP error belongs to the connection it is about
		q := decode.Packet{Src: p.ErrSrc, Dst: p.ErrDst, SrcPort: p.ErrSport, DstPort: p.ErrDport, Ports: true, Proto: p.ErrProto, Tunnel: p.Tunnel}
		return match(want, &q)
	}
	return false
}
