# NetSniffer

A Layer 3/4 Network IDS built in Python for macOS.

## What it is

NetSniffer monitors live network traffic on a host's active network interface to track IP movement, match traffic against known attack signatures, and flag abnormal network behavior in real time.

## Features

- Live Paccket Capture Analysis: Read and analyze live packets

- IP Traffic Monitoring: Track source and destination IP addresses and monitor communication patterns.

- Protocol Analysis: Inspect IPv4, IPv6, TCP, UDP, ICMP, and DNS traffic.

- Port Scan Detection: Identify hosts exhibiting suspicious port-scanning behavior.

- SYN Flood Detection: Identify unusual concentrations of TCP SYN packets.

- DNS Anomaly Detection: Flag unusual DNS query patterns and potentially suspicious activity.

- Signature-Based Detection: Match network traffic against configurable rules and known attack patterns.

- Security Alerts: Generate alerts containing timestamps and detection details.

## Requirements

<!--
What must be on the machine before build/run. Include OS version,
toolchain, and any system library. Keep to one line per item.
-->

- <OS version>
- <Toolchain / runtime>
- <System dependency>

## Quick start

<!--
The shortest path from clone to "I see something working". Commands
must be copy-pasteable and correct. If it needs privilege, say so
inline — don't bury it in a later section.
-->

### Build

```bash
<commands>
```

### Run

```bash
<commands>
```

<!-- Note where output/state lands (DB path, log file, socket) so
     users know where to look. -->

## Usage

<!--
A short walkthrough: what the main interface shows, how to read an
alert, how to silence/tune a rule. A screen or two at most — if it
grows past that, move it to docs/usage.md and link it. Screenshots
go here if you have them.
-->

<Walkthrough.>

## Architecture

<!--
Small diagram only — the same one from DESIGN §3.1, or a simplified
version. One or two sentences describing the split. Link out to
DESIGN.md for anything more. Do NOT duplicate the full architecture
here; it will drift out of sync.
-->

![image](images/systemdesign.jpg)

[for more detail](DESIGN.md)

## Status

<!--
Honest one-liner. "Early development", "v0.1 — capture works,
detection rules untuned", etc. Link to CHANGELOG.md if it exists.
This section buys you credibility; use it.
-->

Status 0.0.1 working on documents

## Limitations

<!--
Things a user will hit within the first 10 minutes. Operating-system
constraints, framing assumptions, anything not stored. Being upfront
here is what separates a professional README from a marketing page.
-->
