// Package engine puts packets together into connections, and connections into
// access paths: one source, one destination, one port.
package engine

import (
	"net/netip"

	"nakadi/internal/decode"
	"nakadi/internal/sniff"
)

// Result says how a connection attempt ended.
type Result uint8

// Results.
const (
	OK      Result = iota // answered
	Refused               // TCP reset or ICMP unreachable
	Silent                // no reply at all
)

func (r Result) String() string { return [...]string{"open", "refused", "no reply"}[r] }

// Access flags.
const (
	Guessed  = 1 << iota // the capture began mid-connection, direction is inferred
	Content              // the application was recognised by content, not by port
	Tunneled             // seen inside a tunnel
)

// Bucket is the traffic of one access path in one slice of time.
type Bucket struct {
	I     uint32 // slice number
	Conns uint32 // connections opened
	Pkts  uint32
	Up    uint64 // bytes, source to destination
	Dn    uint64 // bytes, destination to source
}

// Access is one path: who connects to whom, on which port and protocol.
type Access struct {
	Src, Dst uint32 // positions in Dataset.Hosts
	Port     uint16
	Proto    uint8
	Flags    uint8
	Tunnel   uint8
	App      sniff.App
	Weak     sniff.Weak
	Conns    uint32
	Open     uint32 // connections answered
	Refused  uint32
	Silent   uint32
	Retrans  uint32
	RTT      uint32 // median-like average of TCP handshakes, microseconds
	PktsUp   uint64
	PktsDn   uint64
	Up, Dn   uint64
	First    int64 // nanoseconds since the epoch
	Last     int64
	Names    []string // server names the clients asked for
	Version  string   // software the server announced
	Series   []Bucket
}

// Status is the verdict for the whole path.
func (a *Access) Status() Result {
	switch {
	case a.Open > 0:
		return OK
	case a.Refused > 0:
		return Refused
	}
	return Silent
}

// Bytes in both directions.
func (a *Access) Bytes() uint64 { return a.Up + a.Dn }

// Host is an address seen in the capture, or a network when there were too
// many addresses to keep apart.
type Host struct {
	Addr   decode.IP
	Bits   uint8 // 32 or 128, less for a network
	Name   string
	Names  []string // every name seen for it
	Server bool     // it answered on some port
}

// IP converts to the standard type.
func (h *Host) IP() netip.Addr { return netip.AddrFrom16(h.Addr).Unmap() }

// String is the address, or the network in CIDR form.
func (h *Host) String() string {
	ip := h.IP()
	if int(h.Bits) < ip.BitLen() {
		return netip.PrefixFrom(ip, int(h.Bits)).String()
	}
	return ip.String()
}

// Conn is a single connection, kept for details.
type Conn struct {
	Access uint32
	Sport  uint16
	Result Result
	Pkts   uint32
	Up, Dn uint64
	First  int64
	Last   int64
}

// Severity of a finding.
type Severity uint8

// Severities.
const (
	Notice Severity = iota
	Warning
	Alert
)

// Finding is something in the capture worth a look.
type Finding struct {
	Kind     string
	Severity Severity
	Title    string
	Text     string
	Query    string // filter that shows the evidence
	First    int64
	Last     int64
	Marks    []uint32 // time slices where it happened
}

// Meta describes the capture.
type Meta struct {
	Packets    uint64
	Bytes      uint64 // on the wire
	First      int64
	Last       int64
	Conns      uint64
	Format     string
	Links      []uint32
	Truncated  bool   // the file ended inside a packet
	Damaged    string // why reading stopped early
	CutPkts    uint64 // packets stored without their end (snaplen)
	NonIP      map[string]uint64
	CapturedOn string // the address that took part in nearly everything
	Folded     bool   // sources were kept by network after a limit
	ConnsCut   bool   // the list of single connections is not complete
}

// Dataset is the finished analysis.
type Dataset struct {
	Meta     Meta
	Hosts    []Host
	Access   []Access
	Conns    []Conn
	Findings []Finding
	T0       int64 // start of slice 0
	Width    int64 // nanoseconds per slice
	Slices   uint32
}
