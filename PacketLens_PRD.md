# PacketLens Product Requirements Document

## Overview
PacketLens is a Rust-based tool for analyzing TCPdump (`.pcap`) files. It provides detailed packet analysis, call/session segregation, and a terminal user interface (TUI) for interactive visualization using the `ratatui` crate.

## Core Features

1. **PCAP File Parsing**
   - Read and parse standard TCPdump `.pcap` files.
   - Efficient handling of large files.

2. **Detailed Packet Analysis**
   - Decode Ethernet, IP, TCP/UDP, and application layer protocols.
   - Display statistics: packet counts, protocol breakdowns, flow summaries.
   - Identify anomalies (e.g., retransmissions, malformed packets).

3. **Call Segregation**
   - Automatically group packets by call/session (e.g., VoIP, TCP flows).
   - Support SIP/RTP: group by SIP Call-ID or RTP SSRC.
   - Generic TCP flows: group by 5-tuple (src IP, src port, dst IP, dst port, protocol).
   - Output per-call summaries and allow export of individual calls.

4. **Default Analysis**
   - Provide overall statistics and summaries for the entire capture.
   - List all detected calls/sessions.
   - Allow filtering and focused analysis on specific calls.

5. **Terminal User Interface (TUI)**
   - Use the `ratatui` crate for interactive visualization.
   - Display summaries, call/session lists, and detailed packet views.
   - Allow navigation, filtering, and selection within the TUI.

## User Stories

- As a user, I want to load a pcap file and see a summary of all network activity.
- As a user, I want to see each call/session separated for individual analysis.
- As a user, I want to export or inspect packets belonging to a specific call.
- As a user, I want to detect anomalies or unusual patterns in the traffic.
- As a user, I want to interactively explore analysis results in a TUI.

## Technical Requirements

- Written in Rust for performance and safety.
- CLI and TUI interface for Linux.
- Use crates: `pcap`, `etherparse`, `pktparse`, `ratatui`.
- Modular design for future protocol support.

## Out of Scope (for v1)
- Real-time packet capture.
- GUI interface.
- Deep application-layer protocol analysis (beyond SIP/RTP/TCP/UDP basics).
