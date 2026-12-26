# NetSniffer Design Document

**Status:** Draft · **Last updated:** 2026-12-15 · **Owner:** meisaki

## Table of contents

1. [Overview](#1-overview)
2. [Goals and non-goals](#2-goals-and-non-goals)
3. [Architecture](#3-architecture)
4. [Data flow](#4-data-flow)
5. [Key decisions](#5-key-decisions)
6. [Data structure](#6-detection-engine)

## 1. Overview

NetSniffer is a network intrustion detection system designed for macOS.
It captures live traffic from the active network interface, and parses each captured
packet to raise raise alerts according to the configured detection setting.

## 2. Goals and non-goals

### Goals

- Give user the visibility into suspicious local traffic.
- Detect a useful subset of attacks.
- Keep capture running independently of the UI and vice versa.
- Run entirely on a laptop.

### Requirements

#### Functional

The system must:

- Capture live packets from a named interface.
- Parse IPv4 and IPv6 headers from Ethernet-presented frames.
- Parse TCP/UDP/ICMP headers.
- Extract DNS question name/type from queries.
- Detect SYN Floods when SYN rate to a single destination exceeds threshold.
- Detect port scan when a src contacts **N** unique destination ports in a set time window.
- Detect DNS anomalies when (per source):
  - number of distinct query names within the same domain name
  - domain name is too long
  - NXDOMAIN responses exceed threshold in a set time window
  - queries to a single domain name exceeds threshold
- Generate alerts upon detection, and show them on GUI.
- Store packet metadata and generated alerts

The system should:

- Let user configure detection threshold/ time-window.
- Let user stop the capturing process.
- Reload detection configuration without restarting capture.
- Export alerts as JSON.
- show live counters for captured/ queued/ dropped packets.

#### Non-functional

The system must:

- Sustain packet drop rate at under 2%.
- Delete packet metadata older than 7 days.
- Retain historical alerts permanently.
- Keep memory use under 1GB.
- Run capturing & detection as separate process from GUI
- Keep the GUI usable even if capturing stops.

#### Out of Scope

- Packet payload storage
- Multi-Platform support
- non-Ethernet-presented link types (macOS automatically translate )

## 3. Architecture

### 3.1 Component diagram

![system design](images/systemdesign.jpg)

### 3.2 Components

| Component           | Runs as | Owns                             | Does not own       |
| ------------------- | ------- | -------------------------------- | ------------------ |
| NetSniffer Frontend | process | DashBoard, user input            | packet data, DB    |
| NetSniffer Backend  | process | Capture thread, Detection thread | GUI                |
| Capture thread      | thread  | packet data                      | Parsing, detection |
| Detectoion thread   | thread  | rulesets, parsing                | raw capture        |
| DB                  | ?       | alert records, metadata          | config             |
| config              | file    | rule configuration               |                    |

### 3.3 Process model

- NetSniffer Frontend: GUI, takes info from backend and DB for historical data.
- NetSniffer Backend: capture, detection, storage. single process with two threads.

Separate frontend and backend to avoid the whole system crashing from one side's error.
originally three processes with capture/detection/gui, but changed to two process model to reduce communication overhead between capture & detection.

## 4. Data flow

1. capture thread captures a packet from network interface.
2. packet is enqueued into shared memory, dropped if full
3. detection thread parse the first packet in queue.
4. parsed packet is checked against the rules and alerted if threshold is crossed
5. alert is written to DB and pushed to GUI

## 5. Key decisions

- what language to use
  With the live capturing, efficiency/speed is the most important thign to consider.
  There are python library built on libpcap, but being python it's slower than C.
  C fits the goal, but memory management could be an annoyance.
  Rust is at the spot where it's closer to C in terms of speed, and do away with manual memory management.

- process model
  see [3.3](#33-process-model)

- data management

Storing the whole packet is ideal, but it would pile up very quickly.
Only keep the metadata, and delete anything older than 7 days, maybe make it configurable.

Historical alerts should be stored more permanently to see past alerts.

## 6 Data structures

### 6.1 Rules / logic

Port scan:

- condition: `count(dest_ports) > threshold` for a single connection [src_ip -> dest_ip] in a time window.
- threshold: acceptable number of unique ports accessed.

```
amended

  key:(source_ip, dest_ip)

  value: queue[(timestamps, dest_port)]
```

Syn flood:

- condition: `count(completed_handshakes) / count(total_syn_rcvd)  < threshold`
- threshold: acceptable completion rate. anything below is syn flood

```
amended


for connections:

key: (source ip, dest ip, source port, dest port)
value: status <SYN_SENT | SYNACK_RECIEVED | CONNECTED>, first_timestamp, last_timestamp

for syn floods:

key: dest_ip
val: total_syn, complete_connection
```

DNS - unqie subdomain:

- condition: `count(queries_to_domain.unique_subdomain) > threshold` in a time window

DNS - domain too long:

- condition: `length(domain_name) > threshold` for a single query

DNS - NXDOMAIN responses:

- condition: `count(response === NXDOMAIN) > threshold` in a time window

DNS - repeated queries:

- condition: `count(query_to_single_domain) > threshold` in a time window

```
For DNS anomalies:
key: source_ip, base_domain
value: [subdomains], [nxdomains], [beacons]
```

### 6.2 Alerts

alert structure:

- Timestamp
- Alert type
- Source IP
- Destination IP
- Severity
- Detection details (e.g. number of unique ports detected)
- Detection rule ID

### 6.3 Storage

Store alerts and packet metadata.

- metadata should be deleted after 7 days.
- alerts should be stored on permanent basis

#### Alerts:

- Timestamp
- Alert type
- Source IP
- Destination IP
- Detection details (e.g. number of unique ports detected)

#### Packet Metadata:

- source ip
- destination ip
- timestamp
