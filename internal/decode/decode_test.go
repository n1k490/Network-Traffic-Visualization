package decode_test

import (
	"net/netip"
	"testing"

	"nakadi/internal/decode"
	"nakadi/internal/testcap"
)

func addr(ip decode.IP) string { return netip.AddrFrom16(ip).Unmap().String() }

func one(t *testing.T, link uint32, b []byte) decode.Packet {
	t.Helper()
	var d decode.Decoder
	p, _ := d.Decode(link, b, len(b))
	if len(p) == 0 {
		t.Fatalf("link %d: nothing decoded", link)
	}
	return p[0]
}

func TestLinks(t *testing.T) {
	ip4 := testcap.IP("10.20.30.40", "192.168.0.2", 6, testcap.Seg(443, 50000, 7, 8, testcap.SYN|testcap.ACK, []byte("hi")))
	ip6 := testcap.IP("2001:db8::1", "2001:db8::2", 17, testcap.Datagram(53, 40000, []byte("answer")))
	vlan := testcap.Ether(ip4)
	vlan = append(append(append([]byte{}, vlan[:12]...), 0x81, 0, 0, 10), vlan[12:]...)
	sll := append([]byte{0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 8, 0}, ip4...)
	sll2 := append([]byte{8, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0}, ip4...)
	for name, x := range map[string]struct {
		link     uint32
		b        []byte
		src, dst string
		sp, dp   uint16
	}{
		"ethernet":     {1, testcap.Ether(ip4), "10.20.30.40", "192.168.0.2", 443, 50000},
		"ipv6":         {1, testcap.Ether(ip6), "2001:db8::1", "2001:db8::2", 53, 40000},
		"vlan":         {1, vlan, "10.20.30.40", "192.168.0.2", 443, 50000},
		"linux any":    {113, sll, "10.20.30.40", "192.168.0.2", 443, 50000},
		"linux any v2": {276, sll2, "10.20.30.40", "192.168.0.2", 443, 50000},
		"raw":          {101, ip4, "10.20.30.40", "192.168.0.2", 443, 50000},
	} {
		p := one(t, x.link, x.b)
		if addr(p.Src) != x.src || addr(p.Dst) != x.dst || p.SrcPort != x.sp || p.DstPort != x.dp {
			t.Errorf("%s: %s:%d to %s:%d", name, addr(p.Src), p.SrcPort, addr(p.Dst), p.DstPort)
		}
	}
}

func TestTunnel(t *testing.T) {
	in := testcap.Ether(testcap.IP("172.16.0.5", "172.16.0.6", 6, testcap.Seg(1000, 80, 1, 0, testcap.SYN, nil)))
	vx := append([]byte{8, 0, 0, 0, 0, 0, 42, 0}, in...)
	b := testcap.Ether(testcap.IP("10.0.0.1", "10.0.0.2", 17, testcap.Datagram(50000, 4789, vx)))
	var d decode.Decoder
	p, _ := d.Decode(1, b, len(b))
	if len(p) != 2 || p[0].Tunnel != decode.NoTunnel || p[1].Tunnel == decode.NoTunnel || addr(p[1].Src) != "172.16.0.5" || p[1].DstPort != 80 {
		t.Fatalf("%+v", p)
	}
}

func TestICMPErrorNamesTheConnection(t *testing.T) {
	inner := testcap.IP("192.168.0.2", "10.20.30.40", 17, testcap.Datagram(5000, 161, nil))
	b := testcap.Ether(testcap.IP("10.20.30.40", "192.168.0.2", 1, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, inner...)))
	p := one(t, 1, b)
	if !p.Err || addr(p.ErrSrc) != "192.168.0.2" || p.ErrDport != 161 {
		t.Fatalf("%+v", p)
	}
}

func FuzzDecode(f *testing.F) {
	ip := testcap.IP("10.20.30.40", "192.168.0.2", 6, testcap.Seg(443, 50000, 7, 8, testcap.SYN, []byte("hello")))
	for _, l := range []uint32{0, 1, 9, 50, 101, 104, 105, 108, 113, 127, 149, 192, 228, 229, 239, 258, 276} {
		f.Add(l, testcap.Ether(ip))
		f.Add(l, ip)
	}
	f.Fuzz(func(t *testing.T, link uint32, b []byte) {
		var d decode.Decoder
		for i := 0; i < 2; i++ {
			p, _ := d.Decode(link, b, len(b)+i*1000)
			for _, x := range p {
				if x.PayloadLen < 0 || len(x.Payload) > len(b) {
					t.Fatalf("%+v", x)
				}
			}
		}
	})
}
