# nakadi

Upload a tcpdump capture and see who connects to whom, on which port and protocol. Click a host and only that host is left: who reaches it, on which of its ports. Every view can be exported.

One program, nothing to install beside it: no database, no internet access, no other files.

![One server and everybody who connects to it](docs/threads.png)

## Start

    bin/nakadi-linux-amd64

Open http://127.0.0.1:8090. The password is printed once, at the first start; `nakadi passwd` sets your own. On ARM run `nakadi-linux-arm64`, on Windows `nakadi-windows-amd64.exe`; with `-open` it opens the browser too.

Captures are kept in `./nakadi-data` for 7 days, then deleted.

There is a capture to try it with in `samples/server.pcap.gz`: a lab server, 10.20.30.40, with five open ports and 647 clients.

## Take a capture

    tcpdump -i any -s 600 -w srv.pcap

600 bytes of each packet are enough for addresses, ports, sizes and names. Files of `tcpdump -C` or `-G` can be dropped together and are read as one capture.

A server can also send its capture by itself. The start page shows this line with your token, which can upload and nothing else:

    curl -T srv.pcap -H "Authorization: Bearer TOKEN" http://HOST:8090/api/upload/srv.pcap

## Use it

- **Threads, Orbit, Towers** are three pictures of the same data, **List** is the full table. The filter stays when you switch.
- **Every IP** draws each address by itself, up to 10,000 at once: every tag hangs on the threads of the ports it used. Choose a port to see who used that one, or leave all ports on to see everybody in total. Press play to see who was busy when.
- **Click a host** to see only that host. *Incoming* is who connects to it, *Outgoing* is where it connects to.
- **Click a port** to see who uses it. Hold Ctrl to pick several.
- **Networks**: many addresses from one network are drawn as one mark, for example `172.16.0.0/16, 416 hosts`. Servers and clients that stand out keep a mark of their own. Click a network to look inside. Lists and exports always have every address, unless you ask for one line per network.
- **Drag over the timeline** to look at a part of the capture, or press play to watch it.
- **Export** writes exactly what is on the screen: Excel (one sheet per port), CSV, text, report with picture, JSON, PNG, SVG, the matching packets as pcap, iptables and nftables rules.
- **Names** in the menu gives addresses and networks your own names, one per line: `10.20.4.0/24 Staff`.

![Every address that connects to one server](docs/every.png)

| Orbit, a whole network | Towers, one server |
| --- | --- |
| ![](docs/orbit.png) | ![](docs/towers.png) |

The address in the browser holds the whole state, so it can be bookmarked or sent to a colleague.

### Filter

Words are combined with "and", values with commas mean "or", a minus excludes.

| Filter | Shows |
| --- | --- |
| `10.20.30.40` | who connects to this address |
| `dst:10.20.30.40 port:443,8443` | who connects to it on these two ports |
| `src:172.16.0.0/16 -src:172.16.0.9` | a network without one address |
| `src:internet` | everybody from public addresses; also `private`, `multicast` |
| `port:53/udp`, `port:8000-8100`, `port:icmp` | one port with protocol, a range, a protocol without ports |
| `app:ssh` | a service on any port, recognised by content |
| `result:failed` | attempts that were refused or got no reply; also `open`, `refused`, `silent` |
| `name:example.com` | names from DNS, TLS and HTTP |

### Without a browser

    nakadi report -q "dst:10.20.30.40" srv.pcap
    nakadi report -q "dst:10.20.30.40 port:443" -f xlsx -o https.xlsx srv.pcap
    timeout --foreground 60 tcpdump -i any -s 600 -w - | nakadi report -net -

`nakadi report -h` lists the formats.

## Run it as a service

    install -m 755 bin/nakadi-linux-amd64 /usr/local/bin/nakadi
    install -m 644 deploy/nakadi.conf /etc/nakadi.conf
    install -m 644 deploy/nakadi.service /etc/systemd/system/nakadi.service
    systemctl daemon-reload
    systemctl enable --now nakadi
    journalctl -u nakadi | grep password

Your own password: `nakadi passwd -config /etc/nakadi.conf`.

It listens on 127.0.0.1. To reach it from other machines, put it behind nginx (`deploy/nginx.conf`), or set `listen = 0.0.0.0:8090` together with `cert` and `key`. Captures show who talks to whom in your network, so do not send them over plain HTTP.

After five wrong passwords an address has to wait, up to five minutes. For fail2ban the log line is:

    failregex = failed login from <HOST>$

## What it can and cannot know

- **Source** is who opened the connection. When the capture began in the middle of one, the direction is inferred from the port and marked "direction inferred".
- **Open** means somebody answered. **Refused** is a TCP reset or an ICMP error, **no reply** is silence.
- A port that listens but was not used during the capture leaves no trace in it, so it cannot be shown.
- Encrypted content stays closed. The name in a TLS handshake is read, what follows is not.
- The generated firewall rules allow what was seen. Whoever was quiet during the capture is missing, so read them first.
- Beyond 400,000 different paths, as in a flood, further addresses are counted by network, and the page says so.

Formats: pcap, pcapng, gzip and bzip2 of both. Link types: Ethernet with VLAN, `-i any`, raw IP, PPP, PPPoE, MPLS, Wi-Fi and others. Tunnels: GRE, IP in IP, VXLAN, GENEVE, ERSPAN.

Time and memory on two cores: 231 MB in 0.1 s; 4.6 GB with 40 million packets in half a minute and 0.9 GB of memory.

## Settings

Flags, or `name = value` lines in a file given with `-config`.

| Name | Default | |
| --- | --- | --- |
| `listen` | `127.0.0.1:8090` | address and port |
| `data` | `nakadi-data` | captures, names and the password hash |
| `keep` | `7` | days until a capture is deleted, 0 keeps it |
| `keep-files` | `true` | keep the uploaded file; needed to export packets |
| `max-upload` | `4GB` | 0 for no limit |
| `cert`, `key` | | HTTPS without a web server in front |
| `no-login` | `false` | no password, only together with a 127.0.0.1 address |

## Build

Go 1.22 or newer, nothing else:

    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o nakadi .
    go test ./...

`GOOS=windows GOARCH=amd64` in front builds the Windows program.

The fonts Noto Sans, Handjet, Sofia Sans and Overpass are included under the SIL Open Font License, see `web/fonts/LICENSES.txt`.
