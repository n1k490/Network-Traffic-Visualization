package pcap_test

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"nakadi/internal/pcap"
	"nakadi/internal/testcap"
)

func readAll(t testing.TB, b []byte) (out []pcap.Packet, r *pcap.Reader, err error) {
	t.Helper()
	r, err = pcap.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	for {
		var p pcap.Packet
		if err := r.Next(&p); err == io.EOF {
			return out, r, nil
		} else if err != nil {
			return out, r, err
		}
		p.Data = append([]byte(nil), p.Data...)
		out = append(out, p)
	}
}

func sample(links ...uint32) *testcap.Cap {
	c := testcap.New()
	for i := 0; i < 20; i++ {
		c.Frame(links[i%len(links)], bytes.Repeat([]byte{byte(i)}, 40+i))
	}
	return c
}

func TestRoundTrip(t *testing.T) {
	for _, links := range [][]uint32{{1}, {113}, {1, 113, 276}} {
		c := sample(links...)
		got, r, err := readAll(t, c.Bytes())
		if err != nil {
			t.Fatal(links, err)
		}
		if len(got) != len(c.Packets) {
			t.Fatalf("%v: %d packets, want %d", links, len(got), len(c.Packets))
		}
		for i, p := range got {
			w := c.Packets[i]
			if p.TS != w.TS || p.Link != w.Link || p.Wire != w.Wire || !bytes.Equal(p.Data, w.Data) {
				t.Errorf("%v: packet %d came back changed: %d/%d link %d/%d", links, i, p.TS, w.TS, p.Link, w.Link)
			}
		}
		if ng := len(links) > 1; ng != strings.Contains(strings.ToLower(r.Format), "ng") {
			t.Errorf("%v: format is %q", links, r.Format)
		}
	}
}

func TestBigEndianMicroseconds(t *testing.T) {
	var b bytes.Buffer
	for _, v := range []any{uint32(0xa1b2c3d4), uint16(2), uint16(4), uint32(0), uint32(0), uint32(65535), uint32(1), uint32(1700000000), uint32(250000), uint32(3), uint32(60)} {
		binary.Write(&b, binary.BigEndian, v)
	}
	b.WriteString("abc")
	got, _, err := readAll(t, b.Bytes())
	if err != nil || len(got) != 1 {
		t.Fatal(len(got), err)
	}
	if got[0].TS != 1700000000_250000000 || got[0].Wire != 60 || string(got[0].Data) != "abc" {
		t.Errorf("%+v", got[0])
	}
}

func TestGzip(t *testing.T) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write(sample(1).Bytes())
	z.Close()
	if got, _, err := readAll(t, b.Bytes()); err != nil || len(got) != 20 {
		t.Fatal(len(got), err)
	}
}

func TestCutAnywhere(t *testing.T) {
	for _, links := range [][]uint32{{1}, {1, 113}} {
		full := sample(links...).Bytes()
		for n := 0; n < len(full); n++ {
			got, r, err := readAll(t, full[:n])
			if err != nil && err != pcap.ErrDamaged && r != nil {
				t.Fatalf("cut at %d: %v", n, err)
			}
			if len(got) > 20 {
				t.Fatalf("cut at %d: %d packets", n, len(got))
			}
		}
	}
}

func TestNotACapture(t *testing.T) {
	for name, b := range map[string]string{"empty": "", "text": "hello, this is not a capture", "zip": "PK\x03\x04aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "xz": "\xfd7zXZ\x00aaaaaaaaaaaaaaaaaaaaaaaaaa", "zstd": "\x28\xb5\x2f\xfdaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if _, _, err := readAll(t, []byte(b)); err == nil {
			t.Errorf("%s was accepted", name)
		} else if len(err.Error()) < 12 {
			t.Errorf("%s: %q does not explain anything", name, err)
		}
	}
}

func FuzzReader(f *testing.F) {
	f.Add(sample(1).Bytes())
	f.Add(sample(1, 113).Bytes())
	f.Fuzz(func(t *testing.T, b []byte) { readAll(t, b) })
}
