// Package sniff recognises application protocols by content, reads the names
// that travel in clear (DNS, TLS SNI, HTTP Host, DHCP), and falls back to the
// port number when a payload says nothing.
package sniff

// App is an application protocol.
type App uint8

// Known applications.
const (
	Unknown App = iota
	HTTP
	HTTPS
	TLS
	QUIC
	SSH
	Telnet
	RDP
	VNC
	WinRM
	FTP
	SMB
	NFS
	Rsync
	TFTP
	ISCSI
	DNS
	MDNS
	LLMNR
	DHCP
	NTP
	LDAP
	LDAPS
	Kerberos
	SNMP
	Syslog
	Zabbix
	RADIUS
	NetBIOS
	SSDP
	ICMP
	SMTP
	SMTPS
	IMAP
	IMAPS
	POP3
	POP3S
	MySQL
	PostgreSQL
	MSSQL
	Oracle
	Redis
	MongoDB
	Memcached
	Elasticsearch
	ClickHouse
	Cassandra
	Kafka
	RabbitMQ
	MQTT
	SIP
	STUN
	OpenVPN
	WireGuard
	IKE
	L2TP
	PPTP
	VXLANApp
	GENEVEApp
	BGP
	HTTPProxy
	SOCKS
	Kubernetes
	Etcd
	Kubelet
	DoT
	Prometheus
	NodeExporter
	BitTorrent
	Printer
	RTSP
	Modbus
	X11
	RPC
	MSRPC
	GIT
	Docker
	AJP
	JMX
	WHOIS
	TACACS
	NATS
	ZooKeeper
	Consul
	IPP
	WSD
	IGMP
	GRE
	ESP
	OSPF
	VRRP
	SCTP
	numApps
)

// Category groups applications for colour.
type Category string

type info struct {
	name string
	cat  Category
}

var apps = [numApps]info{
	Unknown: {"", "other"}, HTTP: {"HTTP", "web"}, HTTPS: {"HTTPS", "web"}, TLS: {"TLS", "web"}, QUIC: {"QUIC", "web"},
	SSH: {"SSH", "remote"}, Telnet: {"Telnet", "remote"}, RDP: {"RDP", "remote"}, VNC: {"VNC", "remote"}, WinRM: {"WinRM", "remote"},
	FTP: {"FTP", "files"}, SMB: {"SMB", "files"}, NFS: {"NFS", "files"}, Rsync: {"rsync", "files"}, TFTP: {"TFTP", "files"}, ISCSI: {"iSCSI", "files"},
	DNS: {"DNS", "infra"}, MDNS: {"mDNS", "infra"}, LLMNR: {"LLMNR", "infra"}, DHCP: {"DHCP", "infra"}, NTP: {"NTP", "infra"}, LDAP: {"LDAP", "infra"},
	LDAPS: {"LDAPS", "infra"}, Kerberos: {"Kerberos", "infra"}, SNMP: {"SNMP", "infra"}, Syslog: {"Syslog", "infra"}, Zabbix: {"Zabbix", "infra"},
	RADIUS: {"RADIUS", "infra"}, NetBIOS: {"NetBIOS", "infra"}, SSDP: {"SSDP", "infra"}, ICMP: {"Ping", "infra"},
	SMTP: {"SMTP", "mail"}, SMTPS: {"SMTPS", "mail"}, IMAP: {"IMAP", "mail"}, IMAPS: {"IMAPS", "mail"}, POP3: {"POP3", "mail"}, POP3S: {"POP3S", "mail"},
	MySQL: {"MySQL", "db"}, PostgreSQL: {"PostgreSQL", "db"}, MSSQL: {"MSSQL", "db"}, Oracle: {"Oracle", "db"}, Redis: {"Redis", "db"},
	MongoDB: {"MongoDB", "db"}, Memcached: {"Memcached", "db"}, Elasticsearch: {"Elasticsearch", "db"}, ClickHouse: {"ClickHouse", "db"}, Cassandra: {"Cassandra", "db"},
	Kafka: {"Kafka", "db"}, RabbitMQ: {"AMQP", "db"}, MQTT: {"MQTT", "db"}, SIP: {"SIP", "other"}, STUN: {"STUN", "other"},
	OpenVPN: {"OpenVPN", "remote"}, WireGuard: {"WireGuard", "remote"}, IKE: {"IPsec IKE", "remote"}, L2TP: {"L2TP", "remote"}, PPTP: {"PPTP", "remote"},
	VXLANApp: {"VXLAN", "infra"}, GENEVEApp: {"GENEVE", "infra"}, BGP: {"BGP", "infra"}, HTTPProxy: {"HTTP proxy", "web"}, SOCKS: {"SOCKS", "web"},
	Kubernetes: {"Kubernetes API", "infra"}, Etcd: {"etcd", "infra"}, Kubelet: {"kubelet", "infra"}, DoT: {"DNS over TLS", "infra"}, Prometheus: {"Prometheus", "infra"},
	NodeExporter: {"node_exporter", "infra"}, BitTorrent: {"BitTorrent", "other"}, Printer: {"Printer", "other"}, RTSP: {"RTSP", "other"}, Modbus: {"Modbus", "other"},
	X11: {"X11", "remote"}, RPC: {"Sun RPC", "infra"}, MSRPC: {"MS RPC", "infra"}, GIT: {"Git", "files"}, Docker: {"Docker", "infra"}, AJP: {"AJP", "web"},
	JMX: {"JMX", "infra"}, WHOIS: {"WHOIS", "other"}, TACACS: {"TACACS+", "infra"}, NATS: {"NATS", "db"}, ZooKeeper: {"ZooKeeper", "db"}, Consul: {"Consul", "infra"},
	IPP: {"IPP", "other"}, WSD: {"WS-Discovery", "infra"}, IGMP: {"IGMP", "infra"}, GRE: {"GRE", "infra"}, ESP: {"IPsec ESP", "remote"}, OSPF: {"OSPF", "infra"},
	VRRP: {"VRRP", "infra"}, SCTP: {"SCTP", "other"},
}

// Name is the display name, empty for Unknown.
func (a App) Name() string {
	if a >= numApps {
		return ""
	}
	return apps[a].name
}

// Cat is the colour group.
func (a App) Cat() Category {
	if a >= numApps {
		return "other"
	}
	return apps[a].cat
}

// Categories in display order.
var Categories = []Category{"web", "db", "files", "infra", "mail", "remote", "other"}

// ByName finds an application by its display name, ignoring case and spaces.
func ByName(s string) (App, bool) {
	s = fold(s)
	for i := App(1); i < numApps; i++ {
		if fold(apps[i].name) == s {
			return i, true
		}
	}
	return Unknown, false
}

func fold(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b = append(b, c)
		}
	}
	return string(b)
}

var tcpPorts = map[uint16]App{
	20: FTP, 21: FTP, 22: SSH, 23: Telnet, 25: SMTP, 43: WHOIS, 49: TACACS, 53: DNS, 80: HTTP, 88: Kerberos, 110: POP3, 111: RPC,
	135: MSRPC, 139: SMB, 143: IMAP, 179: BGP, 389: LDAP, 443: HTTPS, 445: SMB, 464: Kerberos, 465: SMTPS, 502: Modbus, 514: Syslog, 515: Printer,
	554: RTSP, 587: SMTP, 631: IPP, 636: LDAPS, 853: DoT, 873: Rsync, 989: FTP, 990: FTP, 993: IMAPS, 995: POP3S, 1080: SOCKS, 1433: MSSQL, 1521: Oracle,
	1723: PPTP, 1883: MQTT, 2049: NFS, 2181: ZooKeeper, 2375: Docker, 2376: Docker, 2379: Etcd, 2380: Etcd, 3128: HTTPProxy, 3260: ISCSI, 3268: LDAP, 3269: LDAPS,
	3306: MySQL, 3389: RDP, 4222: NATS, 5060: SIP, 5061: SIP, 5432: PostgreSQL, 5601: HTTP, 5671: RabbitMQ, 5672: RabbitMQ, 5900: VNC, 5901: VNC, 5985: WinRM, 5986: WinRM,
	6000: X11, 6379: Redis, 6443: Kubernetes, 6514: Syslog, 8000: HTTP, 8008: HTTP, 8009: AJP, 8080: HTTP, 8081: HTTP, 8086: HTTP, 8088: HTTP, 8123: ClickHouse, 8443: HTTPS, 8500: Consul,
	8883: MQTT, 8888: HTTP, 9000: HTTP, 9042: Cassandra, 9090: HTTP, 9092: Kafka, 9093: Kafka, 9100: NodeExporter, 9200: Elasticsearch, 9300: Elasticsearch,
	9418: GIT, 9990: HTTP, 9999: JMX, 10050: Zabbix, 10051: Zabbix, 10250: Kubelet, 11211: Memcached, 15672: HTTP, 27017: MongoDB, 27018: MongoDB, 1194: OpenVPN,
}

var udpPorts = map[uint16]App{
	53: DNS, 67: DHCP, 68: DHCP, 69: TFTP, 88: Kerberos, 111: RPC, 123: NTP, 137: NetBIOS, 138: NetBIOS, 161: SNMP, 162: SNMP, 389: LDAP, 443: QUIC, 464: Kerberos, 500: IKE, 514: Syslog,
	546: DHCP, 547: DHCP, 1194: OpenVPN, 1645: RADIUS, 1646: RADIUS, 1701: L2TP, 1812: RADIUS, 1813: RADIUS, 1900: SSDP, 2049: NFS, 3389: RDP, 3478: STUN, 3702: WSD, 4500: IKE, 4789: VXLANApp,
	5060: SIP, 5353: MDNS, 5355: LLMNR, 6081: GENEVEApp, 8472: VXLANApp, 51820: WireGuard,
}

// ByPort guesses the application from a port number.
func ByPort(proto uint8, port uint16) App {
	switch proto {
	case 6:
		return tcpPorts[port]
	case 17:
		return udpPorts[port]
	}
	return Unknown
}

// ByProto names IP protocols that have no ports.
func ByProto(proto uint8) App {
	switch proto {
	case 1, 58:
		return ICMP
	case 2:
		return IGMP
	case 47:
		return GRE
	case 50:
		return ESP
	case 89:
		return OSPF
	case 112:
		return VRRP
	case 132:
		return SCTP
	}
	return Unknown
}

// ProtoName is the lower-case name of an IP protocol.
func ProtoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 2:
		return "igmp"
	case 4:
		return "ipip"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 41:
		return "6in4"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 51:
		return "ah"
	case 58:
		return "icmpv6"
	case 89:
		return "ospf"
	case 103:
		return "pim"
	case 112:
		return "vrrp"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	}
	return "ip" + itoa(int(p))
}

// ProtoNumber is the reverse of ProtoName.
func ProtoNumber(s string) (uint8, bool) {
	for i := 0; i < 256; i++ {
		if ProtoName(uint8(i)) == s {
			return uint8(i), true
		}
	}
	return 0, false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}
