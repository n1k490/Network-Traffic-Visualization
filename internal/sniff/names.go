package sniff

import "encoding/binary"

// Record is one address with a name learned from the network.
type Record struct {
	Addr []byte // 4 or 16 bytes
	Name string
	PTR  bool // from a reverse lookup
}

// ReadDNS reads the addresses in a DNS, mDNS or LLMNR answer. ok is false when the
// payload is not a DNS message.
func ReadDNS(b []byte, add func(Record)) (ok bool) {
	if len(b) < 12 {
		return false
	}
	flags := binary.BigEndian.Uint16(b[2:])
	qd, an, ns, ar := be16(b[4:]), be16(b[6:]), be16(b[8:]), be16(b[10:])
	if flags>>11&15 > 6 || qd > 32 || an > 512 || ns > 512 || ar > 512 || qd+an == 0 {
		return false
	}
	p, asked := 12, ""
	for i := 0; i < qd; i++ {
		name, n, good := dnsName(b, p)
		if !good || len(b) < n+4 {
			return i > 0
		}
		if i == 0 {
			asked = name
		}
		p = n + 4
	}
	if flags&0x8000 == 0 {
		return true
	}
	alias := map[string]string{}
	for i := 0; i < an+ns+ar; i++ {
		name, n, good := dnsName(b, p)
		if !good || len(b) < n+10 {
			return true
		}
		typ, size := be16(b[n:]), be16(b[n+8:])
		p = n + 10
		if len(b) < p+size {
			return true
		}
		data := b[p : p+size]
		switch {
		case typ == 5: // CNAME: remember what the client really asked for
			if t, _, good := dnsName(b, p); good {
				if a, ok := alias[name]; ok {
					alias[t] = a
				} else {
					alias[t] = name
				}
			}
		case typ == 1 && size == 4, typ == 28 && size == 16:
			if a, ok := alias[name]; ok {
				name = a
			} else if name == "" {
				name = asked
			}
			if c := CleanName(name); c != "" {
				add(Record{Addr: data, Name: c})
			}
		case typ == 12:
			if a := reverse(name); a != nil {
				if t, _, good := dnsName(b, p); good {
					if c := CleanName(t); c != "" {
						add(Record{Addr: a, Name: c, PTR: true})
					}
				}
			}
		}
		p += size
	}
	return true
}

// dnsName reads a possibly compressed name and returns the position after it.
func dnsName(b []byte, p int) (string, int, bool) {
	var out []byte
	end, jumps := -1, 0
	for {
		if p >= len(b) {
			return "", 0, false
		}
		n := int(b[p])
		switch {
		case n == 0:
			if end < 0 {
				end = p + 1
			}
			return string(out), end, true
		case n&0xc0 == 0xc0:
			if p+1 >= len(b) || jumps > 20 {
				return "", 0, false
			}
			if end < 0 {
				end = p + 2
			}
			p = (n&0x3f)<<8 | int(b[p+1])
			jumps++
		case n&0xc0 != 0 || p+1+n > len(b) || len(out)+n > 255:
			return "", 0, false
		default:
			if len(out) > 0 {
				out = append(out, '.')
			}
			for _, c := range b[p+1 : p+1+n] {
				if c >= 'A' && c <= 'Z' {
					c += 32
				}
				out = append(out, c)
			}
			p += 1 + n
		}
	}
}

// reverse turns 4.3.2.1.in-addr.arpa into an address.
func reverse(name string) []byte {
	const v4, v6 = ".in-addr.arpa", ".ip6.arpa"
	switch {
	case len(name) > len(v4) && name[len(name)-len(v4):] == v4:
		var a [4]byte
		i, v, digits := 3, 0, 0
		s := name[:len(name)-len(v4)]
		for k := 0; k <= len(s); k++ {
			if k == len(s) || s[k] == '.' {
				if digits == 0 || i < 0 || v > 255 {
					return nil
				}
				a[i] = byte(v)
				i, v, digits = i-1, 0, 0
				continue
			}
			if s[k] < '0' || s[k] > '9' {
				return nil
			}
			v, digits = v*10+int(s[k]-'0'), digits+1
		}
		if i != -1 {
			return nil
		}
		return a[:]
	case len(name) == 63+len(v6) && name[63:] == v6:
		var a [16]byte
		for k := 0; k < 32; k++ {
			c := name[k*2]
			switch {
			case c >= '0' && c <= '9':
				c -= '0'
			case c >= 'a' && c <= 'f':
				c -= 'a' - 10
			default:
				return nil
			}
			pos := 31 - k
			a[pos/2] |= c << (4 * uint(1-pos%2))
		}
		return a[:]
	}
	return nil
}

// ReadDHCP returns the address and host name of a client. The address is empty
// until the server has given one.
func ReadDHCP(b []byte) (addr []byte, host string, ok bool) {
	if len(b) < 240 || binary.BigEndian.Uint32(b[236:]) != 0x63825363 {
		return nil, "", false
	}
	pick := func(a []byte) {
		if addr == nil && a[0]|a[1]|a[2]|a[3] != 0 {
			addr = a
		}
	}
	pick(b[16:20]) // yiaddr
	pick(b[12:16]) // ciaddr
	for p := b[240:]; len(p) >= 2 && p[0] != 255; {
		if p[0] == 0 {
			p = p[1:]
			continue
		}
		n := int(p[1])
		if len(p) < 2+n {
			break
		}
		v := p[2 : 2+n]
		switch {
		case p[0] == 12:
			host = CleanName(string(v))
		case p[0] == 50 && n == 4:
			pick(v)
		}
		p = p[2+n:]
	}
	return addr, host, true
}

// ReadNetBIOS returns the name a Windows host registers for itself.
func ReadNetBIOS(b []byte) string {
	if len(b) < 50 || be16(b[4:]) != 1 || b[12] != 32 {
		return ""
	}
	if op := b[2] >> 3 & 15; b[2]&0x80 != 0 || op != 5 && op != 8 && op != 9 {
		return ""
	}
	var n [16]byte
	for i := range n {
		hi, lo := b[13+i*2]-'A', b[14+i*2]-'A'
		if hi > 15 || lo > 15 {
			return ""
		}
		n[i] = hi<<4 | lo
	}
	if n[15] != 0 && n[15] != 0x20 {
		return ""
	}
	end := 15
	for end > 0 && n[end-1] == ' ' {
		end--
	}
	return CleanName(string(n[:end]))
}
