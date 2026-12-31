package sniff

import "testing"

func FuzzContent(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: portal.example.com\r\n\r\n"), uint16(80))
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"), uint16(22))
	f.Add([]byte{0x16, 3, 1, 0, 50, 1, 0, 0, 46, 3, 3}, uint16(443))
	f.Add([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1}, uint16(53))
	f.Fuzz(func(t *testing.T, b []byte, port uint16) {
		Client(b, port)
		Server(b, port)
		Datagram(b, port, 40000)
		Datagram(b, 40000, port)
		for a := App(0); a < numApps; a++ {
			Later(a, b)
		}
		ReadDNS(b, func(Record) {})
		ReadDHCP(b)
		if n := ReadNetBIOS(b); n != CleanName(n) {
			t.Fatalf("%q", n)
		}
	})
}

func TestNamesFromStrangers(t *testing.T) {
	for in, want := range map[string]string{"portal.example.com": "portal.example.com", "Portal.Example.COM.": "portal.example.com"} {
		if got := CleanName(in); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
	for _, in := range []string{"a\nb", "<script>", "x y", "\x00"} {
		if got := CleanName(in); got == in {
			t.Errorf("%q was kept as it is", in)
		}
	}
}

func TestServices(t *testing.T) {
	if h := Client([]byte("GET /x HTTP/1.1\r\nHost: Portal.example.com:8080\r\n\r\n"), 9999); h.App.Name() != "HTTP" || h.Name != "portal.example.com" {
		t.Errorf("%+v", h)
	}
	if h := Server([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"), 2222); h.App.Name() != "SSH" {
		t.Errorf("%+v", h)
	}
	if a, ok := ByName("postgresql"); !ok || a.Name() != "PostgreSQL" {
		t.Error("PostgreSQL is not found by name")
	}
}
