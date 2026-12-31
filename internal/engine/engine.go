package engine

import (
	"bytes"
	"io"

	"nakadi/internal/decode"
	"nakadi/internal/pcap"
	"nakadi/internal/sniff"
)

const (
	maxSlices  = 1024
	minSlices  = 120       // enough for the replay
	maxBuckets = 4_000_000 // activity kept for all paths together, 32 bytes each
	sliceUnit  = 1e6       // the finest slice is one millisecond
	udpIdle    = 120e9
	icmpIdle   = 60e9
	tcpIdle    = 2 * 3600e9
	headLimit  = 16 << 10 // how much of a stream is read to find a name
	maxNames   = 8
	sweepFlows = 200_000
	crowded    = 800_000 // open connections that suggest a flood
)

// Options limit memory. Zero values mean the defaults.
type Options struct {
	MaxAccess int // after this many paths, new sources are kept by network
	MaxConns  int // single connections kept for details
	// Progress is called now and then with packets read so far; returning
	// false stops the work.
	Progress func(packets uint64) bool
}

// ErrStopped is returned when Progress asked to stop.
var ErrStopped = stopped{}

type stopped struct{}

func (stopped) Error() string { return "stopped" }

type endpoint struct {
	ip    decode.IP
	port  uint16
	proto uint8
}

type flowKey struct {
	a, b   decode.IP
	pa, pb uint16
	proto  uint8
	tun    uint8
}

type accKey struct {
	src, dst uint32
	port     uint16
	proto    uint8
	tun      uint8
}

type series struct {
	exp uint8
	b   []Bucket
}

type nameCount struct {
	name string
	n    uint32
}

type access struct {
	key      accKey
	app      sniff.App
	content  bool
	guessed  bool
	weak     sniff.Weak
	conns    uint32
	open     uint32
	refused  uint32
	silent   uint32
	retrans  uint32
	rttSum   uint64
	rttN     uint32
	pkts     [2]uint64 // 0 from the source, 1 from the destination
	bytes    [2]uint64
	first    int64
	last     int64
	names    []nameCount
	version  string
	series   series
	index    uint32
	flow     *flowKey // set while the direction is unknown: a counts as the source
	cli      int8     // side of the client once content showed it, -1 unknown
	mergedTo *access
	flipped  bool
}

// flow state bits
const (
	sawSYN = 1 << iota
	sawSYNACK
	sawFinA
	sawFinB
	sawRST
	sawRefusal
	sawDataA
	sawDataB
	sawHello // the handshake was timed
)

type piece struct {
	off  int
	data []byte
}

type head struct {
	buf  []byte
	late []piece // arrived before the bytes in front of them
	base uint32
	set  bool // base is known
	done bool
	seen uint8
}

type flow struct {
	key    flowKey
	acc    *access
	cli    int8 // side of the client, -1 unknown
	bits   uint16
	later  uint8
	first  int64
	last   int64
	pkts   [2]uint32
	bytes  [2]uint64
	synAt  int64
	synSeq uint32
	next   [2]uint32
	nextAt [2]int64
	heads  [2]head
}

type connRec struct {
	acc   *access
	sport uint16
	other uint16
	res   Result
	pkts  uint32
	bytes [2]uint64
	first int64
	last  int64
}

type nameInfo struct {
	names []nameCount
	rank  []uint8
}

// Engine analyses packets. Use Read for whole files, then Finish.
type Engine struct {
	opt       Options
	dec       decode.Decoder
	flows     map[flowKey]*flow
	pool      []*flow
	acc       map[accKey]*access
	loose     []*access // direction still unknown
	hostIdx   map[decode.IP]uint32
	hosts     []Host
	hostPkts  []uint64
	buckets   int      // in all series together
	thinAt    int      // when to make them coarser again
	hostPaths []uint32 // paths that begin or end there
	listeners map[endpoint]struct{}
	names     map[decode.IP]*nameInfo
	conns     []connRec
	meta      Meta
	kinds     [decode.NumKinds]uint64
	noise     map[string]uint64
	links     map[uint32]struct{}
	exp       uint8
	t0        int64
	started   bool
	lastTS    int64
	sinceSwp  int
	stop      bool
}

// New prepares an engine.
func New(opt Options) *Engine {
	if opt.MaxAccess <= 0 {
		opt.MaxAccess = 400_000
	}
	if opt.MaxConns <= 0 {
		opt.MaxConns = 500_000
	}
	return &Engine{opt: opt, flows: map[flowKey]*flow{}, acc: map[accKey]*access{}, hostIdx: map[decode.IP]uint32{},
		listeners: map[endpoint]struct{}{}, names: map[decode.IP]*nameInfo{}, noise: map[string]uint64{}, links: map[uint32]struct{}{}}
}

// Read analyses one capture file. Several files, as tcpdump writes them with
// -C or -G, make one capture when they are read in order of time.
func (e *Engine) Read(src io.Reader) error {
	r, err := pcap.NewReader(src)
	if err != nil {
		return err
	}
	if e.meta.Format == "" {
		e.meta.Format = r.Format
	}
	var p pcap.Packet
	for {
		err := r.Next(&p)
		if err == io.EOF {
			break
		}
		if err != nil {
			if e.meta.Packets == 0 {
				return err
			}
			e.meta.Damaged = err.Error()
			break
		}
		e.Packet(&p)
		if e.meta.Packets&0xffff == 0 && e.opt.Progress != nil && !e.opt.Progress(e.meta.Packets) {
			return ErrStopped
		}
	}
	e.meta.Truncated = e.meta.Truncated || r.Truncated
	for _, n := range r.Names {
		e.addName(addrOf(n.Addr), sniff.CleanName(n.Name), 5)
	}
	return nil
}

func addrOf(b []byte) (a decode.IP) {
	if len(b) == 4 {
		return decode.From4(b)
	}
	copy(a[:], b)
	return
}

// Packet takes in one frame.
func (e *Engine) Packet(p *pcap.Packet) {
	ts := p.TS
	if !e.started {
		e.started, e.t0, e.lastTS = true, ts, ts
		e.meta.First, e.meta.Last = ts, ts
	}
	if d := ts - e.lastTS; d > 5*365*24*3600*1e9 || d < -5*365*24*3600*1e9 {
		ts = e.lastTS // a clock that jumps by years is a broken record
	}
	e.lastTS = ts
	e.meta.First, e.meta.Last = min(e.meta.First, ts), max(e.meta.Last, ts)
	e.meta.Packets++
	e.meta.Bytes += uint64(p.Wire)
	if int(p.Wire) > len(p.Data) {
		e.meta.CutPkts++
	}
	if _, ok := e.links[p.Link]; !ok {
		e.links[p.Link] = struct{}{}
		e.meta.Links = append(e.meta.Links, p.Link)
	}
	pkts, kind := e.dec.Decode(p.Link, p.Data, int(p.Wire))
	if kind != decode.KindIP {
		e.kinds[kind]++
		return
	}
	for i := range pkts {
		size := uint64(p.Wire)
		if pkts[i].Tunnel != decode.NoTunnel {
			size = uint64(pkts[i].Size)
		}
		e.ip(ts, size, &pkts[i])
	}
	if e.sinceSwp++; len(e.flows) > sweepFlows && e.sinceSwp > 2*len(e.flows) {
		e.sweep(ts, false)
	} else if len(e.flows) > crowded && e.sinceSwp > crowded/4 {
		e.sweep(ts, true)
	}
}

func canon(p *decode.Packet, sp, dp uint16) (k flowKey, side int) {
	c := bytes.Compare(p.Src[:], p.Dst[:])
	if c < 0 || c == 0 && sp <= dp {
		return flowKey{p.Src, p.Dst, sp, dp, p.Proto, p.Tunnel}, 0
	}
	return flowKey{p.Dst, p.Src, dp, sp, p.Proto, p.Tunnel}, 1
}

func (e *Engine) ip(ts int64, size uint64, p *decode.Packet) {
	switch p.Proto {
	case decode.ProtoTCP:
		if p.Ports {
			e.tcp(ts, size, p)
			return
		}
	case decode.ProtoUDP, decode.ProtoSCTP, 136:
		if p.Ports {
			e.udp(ts, size, p)
			return
		}
	case decode.ProtoICMP, decode.ProtoICMPv6:
		e.icmp(ts, size, p)
		return
	case decode.ProtoIGMP:
		e.noise["IGMP"]++
		return
	}
	if !p.Ports && (p.Proto == decode.ProtoTCP || p.Proto == decode.ProtoUDP) {
		e.noise["IP fragments without ports"]++
		return
	}
	k, side := canon(p, 0, 0)
	f := e.flows[k]
	if f != nil && ts-f.last > udpIdle {
		e.finish(f)
		f = nil
	}
	if f == nil {
		f = e.open(k, ts, int8(side))
	}
	e.count(f, side, ts, size)
}

// open starts a connection. cli is the side of the client, or -1.
func (e *Engine) open(k flowKey, ts int64, cli int8) *flow {
	var f *flow
	if n := len(e.pool); n > 0 {
		f, e.pool = e.pool[n-1], e.pool[:n-1]
		*f = flow{}
	} else {
		f = new(flow)
	}
	f.key, f.cli, f.first, f.last = k, cli, ts, ts
	switch cli {
	case 0:
		f.acc = e.path(k.a, k.b, k.pb, k.proto, k.tun)
	case 1:
		f.acc = e.path(k.b, k.a, k.pa, k.proto, k.tun)
	default:
		kk := k
		f.acc = &access{key: accKey{src: e.host(k.a), dst: e.host(k.b), port: k.pb, proto: k.proto, tun: k.tun}, flow: &kk, cli: -1}
		f.acc.series.exp = e.exp
		e.loose = append(e.loose, f.acc)
	}
	a := f.acc
	if a.first == 0 || ts < a.first {
		a.first = ts
	}
	a.conns++
	e.meta.Conns++
	e.add(&a.series, ts, 0, 0, 1)
	e.flows[k] = f
	return f
}

// path finds or creates the access path of a connection with known direction.
func (e *Engine) path(src, dst decode.IP, port uint16, proto, tun uint8) *access {
	var k accKey
	if len(e.acc) < e.opt.MaxAccess {
		k = accKey{e.host(src), e.host(dst), port, proto, tun}
		if a := e.acc[k]; a != nil {
			return a
		}
	} else {
		// Too many paths to keep apart, as in a flood: from here on addresses
		// that were not seen before are kept by network, in three steps.
		level := 1
		if n := len(e.acc); n >= 2*e.opt.MaxAccess {
			level = 3
		} else if n >= e.opt.MaxAccess*3/2 {
			level = 2
		}
		s, sok := e.hostIdx[src]
		d, dok := e.hostIdx[dst]
		if sok && dok {
			if a := e.acc[accKey{s, d, port, proto, tun}]; a != nil {
				return a
			}
			if level == 2 {
				port = 0
			}
		}
		if level == 3 { // only hosts with very many paths keep their address now
			port = 0
			hub := uint32(max(50, e.opt.MaxAccess/100))
			sok, dok = sok && e.hostPaths[s] >= hub, dok && e.hostPaths[d] >= hub
		}
		if !sok {
			s = e.network(foldAddr(src, level))
		}
		if !dok {
			d = e.network(foldAddr(dst, level))
		}
		k = accKey{s, d, port, proto, tun}
		if a := e.acc[k]; a != nil {
			return a
		}
		e.meta.Folded = true
	}
	e.hostPaths[k.src]++
	e.hostPaths[k.dst]++
	a := &access{key: k, cli: 0}
	a.series.exp = e.exp
	e.acc[k] = a
	return a
}

func foldAddr(ip decode.IP, level int) (decode.IP, uint8) {
	keep := 16 - level // IPv4 /24, /16, /8
	bits := uint8(32 - 8*level)
	if !ip.Is4() {
		keep = 8 - 2*level // IPv6 /48, /32, /16
		bits = uint8(keep * 8)
	}
	for i := keep; i < 16; i++ {
		ip[i] = 0
	}
	return ip, bits
}

func (e *Engine) host(ip decode.IP) uint32 {
	if i, ok := e.hostIdx[ip]; ok {
		return i
	}
	bits := uint8(128)
	if ip.Is4() {
		bits = 32
	}
	i := uint32(len(e.hosts))
	e.hostIdx[ip] = i
	e.hosts = append(e.hosts, Host{Addr: ip, Bits: bits})
	e.hostPkts = append(e.hostPkts, 0)
	e.hostPaths = append(e.hostPaths, 0)
	return i
}

func (e *Engine) network(ip decode.IP, bits uint8) uint32 {
	tag := ip
	tag[0] ^= 0x5a // keeps 10.0.0.0/24 apart from the address 10.0.0.0
	if i, ok := e.hostIdx[tag]; ok {
		return i
	}
	i := uint32(len(e.hosts))
	e.hostIdx[tag] = i
	e.hosts = append(e.hosts, Host{Addr: ip, Bits: bits})
	e.hostPkts = append(e.hostPkts, 0)
	e.hostPaths = append(e.hostPaths, 0)
	return i
}

// count adds a packet to its connection and access path.
func (e *Engine) count(f *flow, side int, ts int64, size uint64) {
	f.last = max(f.last, ts)
	f.pkts[side]++
	f.bytes[side] += size
	a, dir := f.acc, side
	if f.cli == 1 && a.flow == nil {
		dir = 1 - side
	}
	a.pkts[dir]++
	a.bytes[dir] += size
	a.last = max(a.last, ts)
	if dir == 0 {
		e.add(&a.series, ts, size, 0, 0)
	} else {
		e.add(&a.series, ts, 0, size, 0)
	}
}

// add books traffic in the right slice of time. Slices double in width when
// the capture outgrows them, so their number stays bounded.
func (e *Engine) add(s *series, ts int64, up, dn uint64, conns uint32) {
	ms := uint64(0)
	if ts > e.t0 {
		ms = uint64(ts-e.t0) / sliceUnit
	}
	for ms>>e.exp >= maxSlices {
		e.exp++
	}
	if s.exp < e.exp {
		e.buckets -= len(s.b)
		s.coarsen(e.exp)
		e.buckets += len(s.b)
	}
	i := uint32(ms >> e.exp)
	n := len(s.b)
	at := n - 1
	for at >= 0 && s.b[at].I > i {
		at--
	}
	if at < 0 || s.b[at].I != i {
		at++
		if n == cap(s.b) { // grow by a quarter; there are many of these lists
			s.b = append(make([]Bucket, 0, n+n/4+2), s.b...)
		}
		s.b = append(s.b, Bucket{})
		copy(s.b[at+1:], s.b[at:n])
		s.b[at] = Bucket{I: i}
		e.buckets++
	}
	b := &s.b[at]
	b.Conns += conns
	if conns == 0 {
		b.Pkts++
	}
	b.Up += up
	b.Dn += dn
	if e.buckets > max(e.thinAt, maxBuckets) {
		e.thin(ms)
	}
}

// thin makes slices twice as wide for every path, to save memory.
func (e *Engine) thin(ms uint64) {
	e.thinAt = e.buckets + e.buckets/2
	if ms>>e.exp < 2*minSlices {
		return
	}
	e.exp++
	e.buckets = 0
	for _, a := range e.acc {
		if a.series.exp < e.exp {
			a.series.coarsen(e.exp)
		}
		e.buckets += len(a.series.b)
	}
	e.thinAt = e.buckets + e.buckets/2
}

func (s *series) coarsen(exp uint8) {
	shift := exp - s.exp
	s.exp = exp
	out := s.b[:0]
	for _, b := range s.b {
		b.I >>= shift
		if n := len(out); n > 0 && out[n-1].I == b.I {
			o := &out[n-1]
			o.Conns, o.Pkts, o.Up, o.Dn = o.Conns+b.Conns, o.Pkts+b.Pkts, o.Up+b.Up, o.Dn+b.Dn
		} else {
			out = append(out, b)
		}
	}
	if len(out)*3/2+2 < cap(out) {
		out = append(make([]Bucket, 0, len(out)+len(out)/4+1), out...)
	}
	s.b = out
}

func (e *Engine) tcp(ts int64, size uint64, p *decode.Packet) {
	k, side := canon(p, p.SrcPort, p.DstPort)
	f := e.flows[k]
	syn, synack := p.Flags&(decode.SYN|decode.ACK) == decode.SYN, p.Flags&(decode.SYN|decode.ACK) == decode.SYN|decode.ACK
	if f != nil && (syn && (f.bits&sawSYN == 0 || p.Seq != f.synSeq) || ts-f.last > tcpIdle) {
		e.finish(f) // the port pair is used again
		f = nil
	}
	if f == nil {
		cli := int8(-1)
		switch {
		case syn:
			cli = int8(side)
		case synack:
			cli = int8(1 - side)
		default:
			if _, ok := e.listeners[endpoint{p.Dst, p.DstPort, p.Proto}]; ok {
				cli = int8(side)
			} else if _, ok := e.listeners[endpoint{p.Src, p.SrcPort, p.Proto}]; ok {
				cli = int8(1 - side)
			}
		}
		f = e.open(k, ts, cli)
	}
	e.count(f, side, ts, size)
	switch {
	case syn:
		if f.bits&sawSYN == 0 {
			f.synAt, f.synSeq = ts, p.Seq
			f.heads[side].base, f.heads[side].set = p.Seq+1, true
		} else {
			f.synAt = 0 // repeated: the handshake cannot be timed
		}
		f.bits |= sawSYN
	case synack:
		if f.bits&sawSYNACK == 0 {
			f.heads[side].base, f.heads[side].set = p.Seq+1, true
			e.listeners[endpoint{p.Src, p.SrcPort, p.Proto}] = struct{}{}
		} else {
			f.synAt = 0
		}
		f.bits |= sawSYNACK
	case p.Flags&decode.RST != 0:
		f.bits |= sawRST
		data := uint16(sawDataA)
		if side == 1 {
			data = sawDataB
		}
		if f.cli >= 0 && int8(side) != f.cli && f.bits&(sawSYNACK|data) == 0 && f.bits&sawSYN != 0 {
			f.bits |= sawRefusal
		}
	default:
		if f.bits&(sawSYN|sawSYNACK|sawHello) == sawSYN|sawSYNACK && int8(side) == f.cli {
			if f.synAt > 0 && ts > f.synAt {
				f.acc.rttSum += uint64(ts-f.synAt) / 1000
				f.acc.rttN++
			}
			f.bits |= sawHello
		}
	}
	if p.Flags&decode.FIN != 0 {
		f.bits |= sawFinA << side
	}
	n := uint32(p.PayloadLen)
	if n == 0 || syn {
		return
	}
	f.bits |= sawDataA << side
	end := p.Seq + n
	switch {
	case f.nextAt[side] == 0 || int32(end-f.next[side]) > 0:
		f.next[side], f.nextAt[side] = end, ts
	case n > 1 && ts-f.nextAt[side] > 3e6: // old data long after newer data: sent again
		f.acc.retrans++
	}
	if len(p.Payload) > 0 {
		e.look(f, side, p)
	}
}

// look feeds the start of a stream to the protocol recognisers.
func (e *Engine) look(f *flow, side int, p *decode.Packet) {
	h := &f.heads[side]
	if h.done {
		if f.later < 24 && f.cli == int8(side) {
			if app := f.acc.app; app == sniff.HTTP || app == sniff.FTP || app == sniff.SMTP || app == sniff.POP3 || app == sniff.IMAP {
				f.later++
				f.acc.weak |= sniff.Later(app, p.Payload)
			}
		}
		return
	}
	h.seen++
	if !h.set {
		h.base, h.set = p.Seq, true
	}
	data := p.Payload
	if h.buf != nil || p.Seq != h.base && int32(p.Seq-h.base) > 0 && int32(p.Seq-h.base) < headLimit {
		h.join(int(int32(p.Seq-h.base)), data)
		if len(h.buf) == 0 && h.seen < 12 {
			return // wait for the first segment
		}
		data = h.buf
	}
	hint := e.guess(f, side, data)
	if hint.More && len(data) < headLimit && h.seen < 12 {
		if h.buf == nil {
			h.join(0, data)
		}
		return
	}
	e.learn(f, side, hint)
	if hint.App != sniff.Unknown || h.seen >= 3 {
		h.done, h.buf, h.late = true, nil, nil
	}
}

// join puts a segment in its place at the start of the stream.
func (h *head) join(off int, data []byte) {
	if off < 0 || off > headLimit {
		return
	}
	if off > len(h.buf) {
		if len(h.late) < 8 {
			h.late = append(h.late, piece{off, append([]byte(nil), data...)})
		}
		return
	}
	if off+len(data) > len(h.buf) {
		h.buf = append(h.buf[:off], data...)
	}
	for again := true; again; {
		again = false
		for i, p := range h.late {
			if p.off <= len(h.buf) {
				if p.off+len(p.data) > len(h.buf) {
					h.buf = append(h.buf[:p.off], p.data...)
				}
				h.late = append(h.late[:i], h.late[i+1:]...)
				again = true
				break
			}
		}
	}
}

func (e *Engine) guess(f *flow, side int, data []byte) sniff.Hint {
	k := &f.key
	if f.cli < 0 { // no handshake seen: an HTTP request or answer still shows who is who
		sp, dp := k.pa, k.pb
		if side == 1 {
			sp, dp = dp, sp
		}
		if h := sniff.Client(data, dp); h.App == sniff.HTTP || h.App == sniff.HTTPProxy {
			f.cli, f.acc.cli = int8(side), int8(side)
			return h
		}
		if h := sniff.Server(data, sp); h.App == sniff.HTTP {
			f.cli, f.acc.cli = int8(1-side), int8(1-side)
			return h
		}
		return sniff.Hint{}
	}
	if int8(side) == f.cli {
		return sniff.Client(data, f.serverPort())
	}
	return sniff.Server(data, f.serverPort())
}

func (f *flow) serverPort() uint16 {
	if f.cli == 0 {
		return f.key.pb
	}
	return f.key.pa
}

func (f *flow) serverIP() decode.IP {
	if f.cli == 0 {
		return f.key.b
	}
	return f.key.a
}

func (e *Engine) learn(f *flow, side int, h sniff.Hint) {
	a := f.acc
	if h.App != sniff.Unknown && (!a.content || a.app == sniff.TLS) {
		a.app, a.content = h.App, true
	}
	a.weak |= h.Weak
	if h.Name != "" {
		a.names = bump(a.names, h.Name)
		e.addName(f.serverIP(), h.Name, 2)
	}
	if h.Version != "" && a.version == "" {
		a.version = h.Version
	}
}

func bump(list []nameCount, name string) []nameCount {
	for i := range list {
		if list[i].name == name {
			list[i].n++
			for i > 0 && list[i].n > list[i-1].n {
				list[i], list[i-1] = list[i-1], list[i]
				i--
			}
			return list
		}
	}
	if len(list) < maxNames {
		return append(list, nameCount{name, 1})
	}
	return list
}

// addName remembers a name for an address. A higher rank is a better source:
// 5 stored in the file, 4 the host itself or a reverse lookup, 3 DNS, 2 SNI.
func (e *Engine) addName(ip decode.IP, name string, rank uint8) {
	if name == "" {
		return
	}
	n := e.names[ip]
	if n == nil {
		n = &nameInfo{}
		e.names[ip] = n
	}
	for i := range n.names {
		if n.names[i].name == name {
			n.names[i].n++
			n.rank[i] = max(n.rank[i], rank)
			return
		}
	}
	if len(n.names) < maxNames {
		n.names, n.rank = append(n.names, nameCount{name, 1}), append(n.rank, rank)
	}
}

func serviceLike(proto uint8, port uint16) bool {
	return port < 1024 || sniff.ByPort(proto, port) != sniff.Unknown
}

func multicast(ip decode.IP) bool {
	if ip.Is4() {
		return ip[12] >= 224 // multicast and 255.255.255.255
	}
	return ip[0] == 0xff
}

func (e *Engine) udp(ts int64, size uint64, p *decode.Packet) {
	k, side := canon(p, p.SrcPort, p.DstPort)
	f := e.flows[k]
	if f != nil && ts-f.last > udpIdle {
		e.finish(f)
		f = nil
	}
	if f == nil {
		cli := int8(side)
		if serviceLike(p.Proto, p.SrcPort) && !serviceLike(p.Proto, p.DstPort) && !multicast(p.Dst) {
			cli = int8(1 - side) // the capture began between question and answer
		}
		f = e.open(k, ts, cli)
	}
	e.count(f, side, ts, size)
	f.bits |= sawDataA << side
	if p.Proto != decode.ProtoUDP || len(p.Payload) == 0 {
		return
	}
	switch {
	case p.SrcPort == 53 || p.DstPort == 53 || p.SrcPort == 5353 || p.DstPort == 5353 || p.SrcPort == 5355:
		rank := uint8(3)
		if p.SrcPort == 5353 {
			rank = 4
		}
		ok := sniff.ReadDNS(p.Payload, func(r sniff.Record) {
			if r.PTR {
				e.addName(addrOf(r.Addr), r.Name, 4)
			} else {
				e.addName(addrOf(r.Addr), r.Name, rank)
			}
		})
		if ok {
			f.acc.app, f.acc.content = sniff.ByPort(p.Proto, f.serverPort()), true
			if f.acc.app == sniff.Unknown {
				f.acc.app = sniff.DNS
			}
		}
	case p.DstPort == 67 || p.DstPort == 68:
		if a, host, ok := sniff.ReadDHCP(p.Payload); ok {
			f.acc.app, f.acc.content = sniff.DHCP, true
			if a != nil && host != "" {
				e.addName(addrOf(a), host, 4)
			}
		}
	case p.DstPort == 137:
		e.addName(p.Src, sniff.ReadNetBIOS(p.Payload), 4)
	default:
		if h := &f.heads[side]; !h.done {
			h.seen++
			if hint := sniff.Datagram(p.Payload, p.SrcPort, p.DstPort); hint.App != sniff.Unknown {
				f.acc.app, f.acc.content = hint.App, true
				f.acc.weak |= hint.Weak
				h.done = true
			} else if h.seen >= 3 {
				h.done = true
			}
		}
	}
}

func (e *Engine) icmp(ts int64, size uint64, p *decode.Packet) {
	v6 := p.Proto == decode.ProtoICMPv6
	if p.Err {
		refused := !v6 && p.ICMPType == 3 && (p.ICMPCode <= 3 || p.ICMPCode == 9 || p.ICMPCode == 10 || p.ICMPCode == 13) ||
			v6 && p.ICMPType == 1
		q := decode.Packet{Src: p.ErrSrc, Dst: p.ErrDst, Proto: p.ErrProto, Tunnel: p.Tunnel}
		k, side := canon(&q, p.ErrSport, p.ErrDport)
		if f := e.flows[k]; f != nil && refused && f.cli == int8(side) {
			f.bits |= sawRefusal
		}
		e.noise["ICMP errors"]++
		return
	}
	var req, rep bool
	if v6 {
		req, rep = p.ICMPType == 128, p.ICMPType == 129
	} else {
		req, rep = p.ICMPType == 8, p.ICMPType == 0
	}
	if !req && !rep {
		if v6 {
			e.noise["IPv6 neighbour discovery"]++
		} else {
			e.noise["ICMP, other types"]++
		}
		return
	}
	k, side := canon(p, p.ICMPID, p.ICMPID)
	f := e.flows[k]
	if f != nil && ts-f.last > icmpIdle {
		e.finish(f)
		f = nil
	}
	if f == nil {
		cli := int8(side)
		if rep {
			cli = int8(1 - side)
		}
		f = &flow{key: k, cli: cli, first: ts, last: ts}
		src, dst := k.a, k.b
		if cli == 1 {
			src, dst = dst, src
		}
		f.acc = e.path(src, dst, 0, p.Proto, p.Tunnel)
		if f.acc.first == 0 {
			f.acc.first = ts
		}
		f.acc.conns++
		e.meta.Conns++
		e.add(&f.acc.series, ts, 0, 0, 1)
		e.flows[k] = f
	}
	e.count(f, side, ts, size)
	if rep {
		f.bits |= sawSYNACK
	}
}

func (f *flow) result() Result {
	switch f.key.proto {
	case decode.ProtoTCP:
		srv := uint16(sawDataA)
		if f.cli == 0 {
			srv = sawDataB
		}
		switch {
		case f.bits&sawSYN == 0: // began before the capture, so it was accepted
			return OK
		case f.bits&(sawSYNACK|srv) != 0:
			return OK
		case f.bits&sawRefusal != 0:
			return Refused
		}
		return Silent
	case decode.ProtoICMP, decode.ProtoICMPv6:
		if f.bits&sawSYNACK != 0 {
			return OK
		}
		return Silent
	case decode.ProtoUDP, decode.ProtoSCTP, 136:
		switch {
		case f.pkts[0] > 0 && f.pkts[1] > 0:
			return OK
		case f.bits&sawRefusal != 0:
			return Refused
		}
		return Silent
	}
	return OK
}

// finish closes the books on a connection.
func (e *Engine) finish(f *flow) {
	a := f.acc
	res := f.result()
	switch res {
	case OK:
		a.open++
	case Refused:
		a.refused++
	default:
		a.silent++
	}
	if len(e.conns) < e.opt.MaxConns {
		c := connRec{acc: a, res: res, pkts: f.pkts[0] + f.pkts[1], bytes: f.bytes, first: f.first, last: f.last, sport: f.key.pa, other: f.key.pb}
		if f.cli == 1 && a.flow == nil {
			c.sport, c.other = c.other, c.sport
			c.bytes[0], c.bytes[1] = c.bytes[1], c.bytes[0]
		}
		e.conns = append(e.conns, c)
	} else {
		e.meta.ConnsCut = true
	}
	n := uint64(f.pkts[0] + f.pkts[1])
	if f.key.tun == decode.NoTunnel {
		if x, ok := e.hostIdx[f.key.a]; ok {
			e.hostPkts[x] += n
		}
		if y, ok := e.hostIdx[f.key.b]; ok && f.key.a != f.key.b {
			e.hostPkts[y] += n
		}
	}
	delete(e.flows, f.key)
	f.acc, f.heads = nil, [2]head{}
	if len(e.pool) < 1<<16 {
		e.pool = append(e.pool, f)
	}
}

// sweep retires connections that are over, to keep the table small. In a
// flood it also drops attempts that got no answer within a second.
func (e *Engine) sweep(ts int64, flood bool) {
	e.sinceSwp = 0
	for _, f := range e.flows {
		idle := ts - f.last
		over := false
		switch f.key.proto {
		case decode.ProtoTCP:
			closed := f.bits&(sawRST|sawRefusal) != 0 || f.bits&(sawFinA|sawFinB) == sawFinA|sawFinB
			over = closed && idle > 15e9 || f.bits&(sawSYNACK|sawDataA|sawDataB) == 0 && idle > 130e9 || idle > tcpIdle
		case decode.ProtoICMP, decode.ProtoICMPv6:
			over = idle > icmpIdle
		default:
			over = idle > udpIdle
		}
		if flood && !over {
			over = f.pkts[0] == 0 && idle > 1e9 || f.pkts[1] == 0 && idle > 1e9
		}
		if over {
			e.finish(f)
		}
	}
}
