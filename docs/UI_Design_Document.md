# PacketLens UI Design Document

## Overview

PacketLens is a Rust-based terminal user interface (TUI) application for network packet analysis. This document details the UI design, components, and technical features implemented in the application, with particular emphasis on the network performance metrics and call flow visualization.

## Application Structure

The application is structured into five primary tabs:
1. **Summary** - Overall statistics about the PCAP file
2. **Calls** - List of all network calls/connections
3. **CallFlow** - Detailed visualization of a selected call with performance metrics
4. **Packets** - List of all packets
5. **Details** - In-depth information about a selected packet

## UI Components

### 1. Header Bar
- Displays application name "PacketLens"
- Shows navigation tabs with keyboard shortcuts
- Highlights the active tab

### 2. Footer Bar
- Displays help information depending on the current input mode
- Shows available keyboard shortcuts

### 3. Main Content Area
- Content changes based on the selected tab
- Uses borders, colors, and spacing for clear visual hierarchy
- Implements scrollable areas for large datasets

## Call Flow Visualization

The call flow visualization is a key feature of PacketLens, providing a comprehensive view of network interactions with performance metrics. The visualization is divided into two main sections:

### Connection Summary
Enhanced to include detailed network performance metrics:

#### Traffic Statistics
- Total packets and bytes
- Bidirectional packet and byte counts
- Connection duration

#### Connection Status
- Auto-detected states: ESTABLISHED, PROPERLY CLOSED, HALF-CLOSED, RESET/ABORTED, OPENING, UNKNOWN
- Color-coded status indicators (green for healthy, yellow for warning, red for issues)

#### Network Performance Metrics
- **Retransmissions** - Detected duplicate TCP sequence numbers, indicating packet loss
- **Out-of-order Packets** - Packets arriving with sequence numbers lower than previously received
- **Zero Windows** - Instances where flow control window size drops to zero, indicating receiver congestion
- **Duplicate ACKs** - Multiple acknowledgments for the same sequence number
- **Fast Retransmissions** - Packets resent after receiving multiple duplicate ACKs

#### TCP Flag Analysis
- SYN, SYN+ACK, FIN, RST, ACK, PSH+ACK counts
- Data packet counts
- Round-Trip Time (RTT) measurement

#### Performance Rating
- **EXCELLENT**: No retransmissions or zero windows
- **GOOD**: ≤ 2 retransmissions, ≤ 1 zero window
- **FAIR**: ≤ 5 retransmissions, ≤ 3 zero windows
- **POOR**: ≤ 10 retransmissions
- **PROBLEMATIC**: > 10 retransmissions

### Packet Flow Visualization
- Chronological representation of packets between source and destination
- Clear directional indicators with arrows
- Color-coding based on packet types:
  - SYN: Green
  - SYN+ACK: Blue
  - FIN/FIN+ACK: Yellow
  - RST: Red
  - ACK: White
  - PSH+ACK: Cyan
  - Data packets: Magenta
- Timestamp indicators showing elapsed time
- Packet size information
- Technical details for each packet (sequence numbers, window sizes, TCP options)

## Technical Implementation Details

### TCP Performance Analysis

#### 1. Retransmission Detection
```rust
// Track sequence numbers to detect retransmissions
let mut seq_nums_src_to_dst: std::collections::HashSet<u32> = std::collections::HashSet::new();
let mut seq_nums_dst_to_src: std::collections::HashSet<u32> = std::collections::HashSet::new();

// Detect retransmissions
if seq_nums_src_to_dst.contains(&seq) && flags & 0x02 == 0 {
    // Potential retransmission (not a SYN)
    retransmissions += 1;
} else {
    seq_nums_src_to_dst.insert(seq);
}
```

#### 2. Out-of-Order Packet Detection
```rust
// Check for out-of-order
if seq < max_seq_src_to_dst && max_seq_src_to_dst > 0 && seq > 0 {
    out_of_order_count += 1;
} else if seq > max_seq_src_to_dst {
    max_seq_src_to_dst = seq;
}
```

#### 3. Zero Window Detection
```rust
// Detect zero windows
if let Some(win) = packet_info.window_size {
    if win == 0 {
        zero_window_count += 1;
    }
}
```

#### 4. Duplicate ACK Detection
```rust
// Detect duplicate ACKs
if flags & 0x10 != 0 { // ACK flag set
    if let Some(ack) = packet_info.ack_num {
        if let Some(last_ack) = last_ack_src_to_dst {
            if last_ack == ack && ack > 0 {
                *dup_ack_counts.entry(ack).or_insert(0) += 1;
                dup_ack_count += 1;
                // Fast retransmit typically happens after 3 duplicate ACKs
                if dup_ack_counts.get(&ack).unwrap_or(&0) >= &3 {
                    fast_retrans_count += 1;
                }
            }
        }
        last_ack_src_to_dst = Some(ack);
    }
}
```

#### 5. RTT Calculation
```rust
// Initial RTT measurement (SYN to SYN-ACK)
let mut syn_time = None;
let mut syn_ack_time = None;
let mut initial_rtt_ms = None;

// Track SYN/SYN-ACK times for RTT calculation
if flags & 0x02 != 0 && flags & 0x10 == 0 { // SYN
    if syn_time.is_none() {
        syn_time = Some(packet.timestamp);
    }
}
if flags & 0x02 != 0 && flags & 0x10 != 0 { // SYN+ACK
    if syn_ack_time.is_none() {
        syn_ack_time = Some(packet.timestamp);
    }
}

// Calculate initial RTT if available
if let (Some(syn_t), Some(syn_ack_t)) = (syn_time, syn_ack_time) {
    initial_rtt_ms = Some((syn_ack_t - syn_t) * 1000.0);
}
```

## TCP Header Processing

The application parses low-level TCP header information to provide detailed insights:

```rust
// TCP Flags (byte 13)
info.flags = packet.raw_data[tcp_offset + 13];

// Window size (bytes 14-15)
info.window_size = Some(((packet.raw_data[tcp_offset + 14] as u32) << 8) | 
                      (packet.raw_data[tcp_offset + 15] as u32));

// Sequence number (bytes 4-7)
info.seq_num = Some(((packet.raw_data[tcp_offset + 4] as u32) << 24) |
                  ((packet.raw_data[tcp_offset + 5] as u32) << 16) |
                  ((packet.raw_data[tcp_offset + 6] as u32) << 8) |
                   (packet.raw_data[tcp_offset + 7] as u32));

// Acknowledgment number (bytes 8-11)
info.ack_num = Some(((packet.raw_data[tcp_offset + 8] as u32) << 24) |
                  ((packet.raw_data[tcp_offset + 9] as u32) << 16) |
                  ((packet.raw_data[tcp_offset + 10] as u32) << 8) |
                   (packet.raw_data[tcp_offset + 11] as u32));
```

## TCP Options Parsing

PacketLens extracts and displays TCP options, including those critical for performance:

```rust
match option_kind {
    0 => break, // End of options
    1 => {      // No-Op
        option_offset += 1;
        continue;
    }
    2 => {      // MSS
        if option_offset + 4 <= packet.raw_data.len() {
            let mss = ((packet.raw_data[option_offset + 2] as u16) << 8) | 
                     (packet.raw_data[option_offset + 3] as u16);
            info.mss = Some(mss);
            info.tcp_options.push(format!("MSS={}", mss));
            option_offset += 4;
        }
    }
    3 => {      // Window Scale
        if option_offset + 3 <= packet.raw_data.len() {
            let win_scale = packet.raw_data[option_offset + 2];
            info.tcp_win_scale = Some(win_scale);
            info.tcp_options.push(format!("WS={}", win_scale));
            option_offset += 3;
        }
    }
    8 => {      // Timestamp
        if option_offset + 10 <= packet.raw_data.len() {
            let ts_val = ((packet.raw_data[option_offset + 2] as u32) << 24) |
                       ((packet.raw_data[option_offset + 3] as u32) << 16) |
                       ((packet.raw_data[option_offset + 4] as u32) << 8) |
                        (packet.raw_data[option_offset + 5] as u32);
            let ts_ecr = ((packet.raw_data[option_offset + 6] as u32) << 24) |
                       ((packet.raw_data[option_offset + 7] as u32) << 16) |
                       ((packet.raw_data[option_offset + 8] as u32) << 8) |
                        (packet.raw_data[option_offset + 9] as u32);
            info.tcp_timestamp = Some((ts_val, ts_ecr));
            info.tcp_options.push(format!("TS={}:{}", ts_val, ts_ecr));
            option_offset += 10;
        }
    }
    // Other options...
}
```

## Visual Design

### Color Coding
- **Green** - Healthy, established connections, SYN packets
- **Blue** - Destination endpoints, SYN+ACK packets
- **Yellow** - Warning states, FIN packets
- **Red** - Error states, RST packets, problematic metrics
- **Cyan** - Tab highlights, border accents, PSH+ACK packets
- **Magenta** - Data packets
- **White/Gray** - Default text, ACK packets
- **Dark Gray** - Timestamps, packet numbers

### Layout Design
The UI uses a hierarchical layout system with:
- Top navigation bar
- Main content area (dynamic based on tab)
- Bottom help/status bar

Within the CallFlow tab:
1. Top section: Connection summary with performance metrics
2. Bottom section: Scrollable packet flow visualization

## Future Enhancements

1. **TCP Stream Reassembly** - Reassemble and display application layer data
2. **HTTP Protocol Analysis** - Special handling for HTTP requests/responses
3. **Export Capabilities** - Save analysis results to various formats
4. **Advanced Filtering** - Complex filtering based on multiple criteria
5. **Comparative Analysis** - Compare multiple network calls side by side
6. **Latency Analysis** - Detailed breakdowns of latency components
7. **Congestion Window Estimation** - Estimate TCP congestion window

## Conclusion

The PacketLens UI is designed to provide an intuitive yet powerful interface for network analysis, with particular emphasis on TCP performance metrics. The terminal-based interface ensures efficiency and low resource usage while still providing rich visual feedback through color coding and clear layout design.