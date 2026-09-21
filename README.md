# DPI Engine

A multi-threaded **Deep Packet Inspection** engine in C++17.

It reads packets — from a `.pcap` file or a live network interface — parses
Ethernet/IPv4/TCP/UDP, identifies which application each flow belongs to by
reading the **TLS SNI** or **HTTP Host** field, applies blocking rules, and
writes out the surviving traffic plus a report.

The core idea: even though HTTPS encrypts the page you request, the TLS
handshake sends the destination hostname *in the clear* before encryption
starts. That one field is enough to tell YouTube from Netflix from GitHub
without decrypting anything.

---

## Requirements

- A C++17 compiler (clang or gcc)
- CMake ≥ 3.16
- **libpcap** — required, for both file parsing and live capture

```bash
# macOS
brew install libpcap cmake

# Debian / Ubuntu
sudo apt install libpcap-dev cmake build-essential
```

Linux and macOS are supported. Windows is not currently supported (libpcap is
POSIX; a Windows port would need Npcap).

## Build

```bash
cmake -B build -S .
cmake --build build
```

This produces `build/dpi_engine`.

## Usage

**Offline** — read a capture file, write the filtered result:

```bash
./build/dpi_engine <input.pcap> <output.pcap> [options]
```

**Live** — sniff an interface until Ctrl-C (needs root for packet capture):

```bash
sudo ./build/dpi_engine --live <interface> [output.pcap] [options]
```

### Options

| Flag | Description |
|---|---|
| `--block-ip <ip>` | Block an IP. Matches either source or destination. |
| `--block-app <name>` | Block an application by name (see list below). |
| `--block-domain <str>` | Block domains containing this substring. |
| `--lbs <n>` | Load-balancer threads (default: 2). |
| `--fps <n>` | Fast-path threads *per* load balancer (default: 2). |
| `--report-json <file>` | Write a JSON report after processing. |

Total worker threads = `--lbs` × `--fps`. The default 2×2 gives 4.

`--block-app` takes the exact display name: `YouTube`, `Facebook`, `Instagram`,
`Twitter/X`, `Netflix`, `Amazon`, `Google`, `Microsoft`, `Apple`, `WhatsApp`,
`Telegram`, `TikTok`, `Spotify`, `Zoom`, `Discord`, `GitHub`, `Cloudflare`,
`HTTP`, `HTTPS`, `DNS`. An unrecognised name is reported and ignored.

### Examples

```bash
# Identify everything in a capture, change nothing
./build/dpi_engine capture.pcap out.pcap

# Block YouTube and one host, and save a machine-readable report
./build/dpi_engine capture.pcap out.pcap \
    --block-app YouTube --block-ip 192.168.1.50 --report-json report.json

# Block anything whose domain contains "facebook"
./build/dpi_engine capture.pcap out.pcap --block-domain facebook

# Live capture on en0 with 16 worker threads
sudo ./build/dpi_engine --live en0 filtered.pcap --lbs 4 --fps 4
```

## Try it

`generate_test_pcap.py` synthesises a 77-packet capture containing 16 TLS
handshakes with real SNI values, 2 HTTP requests, 4 DNS queries, and 5 packets
from `192.168.1.50` for testing IP rules. It uses only the Python standard
library.

```bash
python3 generate_test_pcap.py          # writes test_dpi.pcap
./build/dpi_engine test_dpi.pcap out.pcap --report-json report.json
```

Output:

```
╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                           ║
║ Total Bytes:                5738                           ║
║ TCP Packets:                  73                           ║
║ UDP Packets:                   4                           ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    77                           ║
║ Dropped:                       0                           ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             40                           ║
║   LB1 dispatched:             37                           ║
║   FP0 processed:              14                           ║
║   FP1 processed:              26                           ║
║   FP2 processed:              12                           ║
║   FP3 processed:              25                           ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########            ║
║ Unknown              16  20.8% ####                  ║
║ DNS                   4   5.2% #                     ║
║ YouTube               1   1.3%                       ║
...
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.netflix.com -> Netflix
  - github.com -> GitHub
  ...
```

## How it works

```
                        ┌──> FastPath ──┐
   pcap / live ──> LB0 ─┤               ├──> output.pcap
        │               └──> FastPath ──┘         +
        │               ┌──> FastPath ──┐      report
        └──────> LB1 ───┤               ├──>
                        └──> FastPath ──┘
```

The reader pulls packets and hands each to a **load balancer** thread. Each LB
forwards to one of its **fast-path** threads. Both stages pick a target by
hashing the connection's five-tuple (src IP, dst IP, src port, dst port,
protocol), so every packet of a given flow always lands on the same fast-path
thread — which is what lets each thread keep its own flow table with no locking.

A fast path does the actual inspection: on the first few packets of a flow it
tries to pull an SNI out of a TLS ClientHello (port 443) or a `Host:` header
(port 80), maps that hostname to an application, then checks the blocking rules.
The verdict is cached on the flow, so later packets skip inspection entirely.

## Report format

`--report-json` writes:

```json
{
  "summary":      { "total_packets", "total_bytes", "tcp_packets",
                    "udp_packets", "forwarded", "dropped",
                    "drop_rate_percent" },
  "thread_stats": { "lb<N>_dispatched", "fp<N>_processed" },
  "app_breakdown":  [ { "app", "packets", "percent", "blocked" } ],
  "detected_snis":  [ { "domain", "app", "blocked" } ],
  "blocked_rules":  { "ips": [], "apps": [], "domains": [] }
}
```

## Limitations

Worth knowing before you trust the output:

- **IPv4 only.** IPv6 packets are not parsed.
- **No TCP reassembly.** A ClientHello split across segments is missed. This is
  rare on synthetic captures, less rare on real traffic.
- **QUIC/HTTP3 is not classified.** UDP/443 is counted but not inspected, so
  traffic from browsers that prefer HTTP/3 shows as `Unknown`.
- **`--block-domain` is a plain substring match** — not a wildcard. `facebook`
  works; `*.facebook.com` does not.
- **Blocking starts at the ClientHello.** A flow can only be identified once the
  hostname arrives, so the TCP handshake packets that precede it are forwarded.
  Blocking a domain drops the rest of the connection, not the whole thing.
- **Checksums are not validated.**
- Flow tables are never evicted, so memory grows on long live captures.

## Layout

```
src/dpi_mt.cpp        the engine — threading, flow tracking, rules, reporting
src/pcap_reader.cpp   pcap file parsing + libpcap live capture
src/packet_parser.cpp Ethernet / IPv4 / TCP / UDP headers
src/sni_extractor.cpp TLS SNI, HTTP Host, DNS name extraction
src/types.cpp         five-tuple, app types, hostname -> application mapping
include/              headers
```

Note that `CMakeLists.txt` builds only the five sources above. Other files under
`src/` are from an earlier single-threaded design and are not part of the build.
