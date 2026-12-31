# Network Packet Sniffer

> Python-based IPv4 packet inspection and structured network traffic reporting.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Live%20capture-Linux-555555?logo=linux)

## Overview

A command-line networking project that demonstrates how packets move through the IPv4 stack. The implementation uses Python's standard library and raw sockets for live capture, parses protocol headers, and exposes structured observations for inspection.

| Component | Purpose |
| --- | --- |
| IPv4 parsing | Source, destination, protocol and header metadata |
| TCP / UDP / ICMP | Protocol-specific header inspection |
| Capture | Bounded capture by packet count or timeout; protocol filters |
| Reporting | Terminal summaries and optional JSON output |
| Service checks | Separate TCP connectivity and banner-inspection mode |

## Get started

Python 3.12 was used for verification. No third-party libraries are required.

```bash
python CodeAlpha_NetworkSniffer.py --help
```

Live capture requires Linux, permission to open an `AF_PACKET` raw socket, and a network environment you are authorised to monitor. Do not capture other people's traffic or publish captured records.

## Validation

- CLI help executed successfully.
- Synthetic IPv4 and UDP header parsing passed against a locally constructed packet.
- Live packet capture was not exercised in the verification environment; ARP is outside the IPv4-selected live capture path.

## Source

[CodeAlpha_NetworkSniffer.py](CodeAlpha_NetworkSniffer.py) contains the capture, parsing, filtering and reporting logic.

**Developed by Malaika Asif** · CodeAlpha cybersecurity internship.
