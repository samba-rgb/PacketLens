use crate::models::{Packet, Protocol, PcapData, Statistics, Call, TcpFlags};
use pcap::Capture;
use etherparse::{SlicedPacket, InternetSlice, TransportSlice, LinkSlice};
use std::path::Path;
use std::collections::HashMap;
use std::net::IpAddr;
use std::error::Error;
use std::fmt;

#[derive(Debug)]
pub enum AnalyzerError {
    PcapError(pcap::Error),
    ParseError(String),
    IoError(std::io::Error),
}

impl fmt::Display for AnalyzerError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            AnalyzerError::PcapError(e) => write!(f, "PCAP error: {}", e),
            AnalyzerError::ParseError(e) => write!(f, "Parse error: {}", e),
            AnalyzerError::IoError(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl Error for AnalyzerError {}

impl From<pcap::Error> for AnalyzerError {
    fn from(err: pcap::Error) -> Self {
        AnalyzerError::PcapError(err)
    }
}

impl From<std::io::Error> for AnalyzerError {
    fn from(err: std::io::Error) -> Self {
        AnalyzerError::IoError(err)
    }
}

pub struct PacketAnalyzer;

// Add a TCP connection state tracking struct
#[derive(Clone)]
struct TcpConnection {
    // IP addresses and ports from the initial SYN packet
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    // Packet indices in this connection
    packet_indices: Vec<usize>,
    // State tracking
    syn_seen: bool,
    syn_ack_seen: bool,
    fin_seen: bool,
    rst_seen: bool,
    // Timestamps
    start_time: f64,
    last_time: f64,
}

impl PacketAnalyzer {
    pub fn analyze_file<P: AsRef<Path>>(path: P) -> Result<PcapData, AnalyzerError> {
        let mut cap = Capture::from_file(path)?;
        let mut packets = Vec::new();
        let mut statistics = Statistics::default();
        
        // Parse packets
        while let Ok(packet) = cap.next_packet() {
            match Self::parse_packet(&packet.data, packet.header.ts.tv_sec as f64 + packet.header.ts.tv_usec as f64 * 1e-6) {
                Ok(parsed_packet) => {
                    statistics.total_packets += 1;
                    statistics.total_bytes += parsed_packet.length;
                    *statistics.protocol_counts.entry(parsed_packet.protocol.clone()).or_insert(0) += 1;
                    
                    packets.push(parsed_packet);
                }
                Err(e) => {
                    eprintln!("Error parsing packet: {}", e);
                }
            }
        }
        
        // Group packets into calls
        let calls = Self::segregate_calls(&packets);
        statistics.total_calls = calls.len();
        
        Ok(PcapData {
            packets,
            calls,
            statistics,
        })
    }
    
    fn parse_packet(packet_data: &[u8], timestamp: f64) -> Result<Packet, AnalyzerError> {
        let packet = match SlicedPacket::from_ethernet(packet_data) {
            Err(e) => return Err(AnalyzerError::ParseError(e.to_string())),
            Ok(packet) => packet,
        };
        
        let mut src_mac = [0u8; 6];
        let mut dst_mac = [0u8; 6];
        
        if let Some(link) = &packet.link {
            match link {
                LinkSlice::Ethernet2(eth) => {
                    src_mac.copy_from_slice(&eth.source());
                    dst_mac.copy_from_slice(&eth.destination());
                }
                // Handle other link types if needed
                _ => {}
            }
        }
        
        let mut src_ip = None;
        let mut dst_ip = None;
        let mut src_port = None;
        let mut dst_port = None;
        let mut protocol = Protocol::Ethernet;
        let mut tcp_flags = None;
        
        match &packet.ip {
            Some(InternetSlice::Ipv4(header, _)) => {
                src_ip = Some(IpAddr::from(header.source()));
                dst_ip = Some(IpAddr::from(header.destination()));
                protocol = Protocol::IPv4;
            }
            Some(InternetSlice::Ipv6(header, _)) => {
                src_ip = Some(IpAddr::from(header.source()));
                dst_ip = Some(IpAddr::from(header.destination()));
                protocol = Protocol::IPv6;
            }
            None => {}
        }
        
        match &packet.transport {
            Some(TransportSlice::Tcp(header)) => {
                src_port = Some(header.source_port());
                dst_port = Some(header.destination_port());
                protocol = Protocol::TCP;
                
                // Extract TCP flags - the flags are in the 13th byte of the TCP header
                // Find the TCP header offset in the raw packet data
                let mut tcp_offset = 14; // Start after Ethernet header
                
                // Skip IP header (based on IP version)
                if let Some(InternetSlice::Ipv4(ipv4_header, _)) = &packet.ip {
                    tcp_offset += ipv4_header.ihl() as usize * 4;
                } else if let Some(InternetSlice::Ipv6(_, _)) = &packet.ip {
                    tcp_offset += 40; // Fixed IPv6 header size
                }
                
                // Now extract the flags from the 13th byte of TCP header
                if tcp_offset + 13 < packet_data.len() {
                    let flags_byte = packet_data[tcp_offset + 13];
                    tcp_flags = Some(TcpFlags::from_byte(flags_byte));
                }
            }
            Some(TransportSlice::Udp(header)) => {
                src_port = Some(header.source_port());
                dst_port = Some(header.destination_port());
                protocol = Protocol::UDP;
                
                // Simple heuristic for RTP detection (even UDP port numbers are often RTP)
                if header.source_port() % 2 == 0 && header.destination_port() % 2 == 0 {
                    // Further analysis could be done here to confirm RTP
                    let payload = packet.payload;
                    if payload.len() > 12 {  // Minimal RTP header size
                        // Check for RTP version (first 2 bits should be 10)
                        if (payload[0] >> 6) == 2 {
                            protocol = Protocol::RTP;
                        }
                    }
                }
            }
            Some(TransportSlice::Icmpv4(_)) => {
                protocol = Protocol::ICMP;
            }
            Some(TransportSlice::Icmpv6(_)) => {
                protocol = Protocol::ICMP;
            }
            Some(TransportSlice::Unknown(_)) => {
                // Leave as is
            }
            None => {}
        }
        
        // Simple SIP detection (text-based protocol on port 5060)
        if (src_port == Some(5060) || dst_port == Some(5060)) {
            let payload = packet.payload;
            if payload.len() > 10 {
                let header_bytes = &payload[..std::cmp::min(payload.len(), 8)];
                if header_bytes.starts_with(b"INVITE ")
                    || header_bytes.starts_with(b"REGISTER")
                    || header_bytes.starts_with(b"OPTIONS ")
                    || header_bytes.starts_with(b"BYE ")
                    || header_bytes.starts_with(b"SIP/2.0 ") {
                    protocol = Protocol::SIP;
                }
            }
        }
        
        Ok(Packet {
            timestamp,
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            length: packet_data.len(),
            raw_data: packet_data.to_vec(),
            tcp_flags,
        })
    }
    
    fn segregate_calls(packets: &[Packet]) -> Vec<Call> {
        let mut calls = Vec::new();
        
        // Track TCP connections by 4-tuple (src_ip, dst_ip, src_port, dst_port)
        let mut tcp_connections: HashMap<String, TcpConnection> = HashMap::new();
        
        // First pass: Identify TCP connections (SYN packets)
        for (idx, packet) in packets.iter().enumerate() {
            // Skip non-TCP packets for now
            if packet.protocol != Protocol::TCP {
                continue;
            }
            
            // We need IP addresses and ports
            if let (Some(src_ip), Some(dst_ip), Some(src_port), Some(dst_port), Some(tcp_flags)) = 
               (packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port, packet.tcp_flags) 
            {
                // Create a bidirectional key for this TCP connection
                let forward_key = format!("{:?}-{:?}-{}-{}", src_ip, dst_ip, src_port, dst_port);
                let reverse_key = format!("{:?}-{:?}-{}-{}", dst_ip, src_ip, dst_port, src_port);
                
                // Check if this is a SYN packet (connection initiation)
                if tcp_flags.syn && !tcp_flags.ack {
                    // This is a new connection (SYN)
                    let connection = TcpConnection {
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        packet_indices: vec![idx],
                        syn_seen: true,
                        syn_ack_seen: false,
                        fin_seen: false,
                        rst_seen: false,
                        start_time: packet.timestamp,
                        last_time: packet.timestamp,
                    };
                    
                    tcp_connections.insert(forward_key, connection);
                }
                // Check if this is a SYN-ACK packet (connection response)
                else if tcp_flags.syn && tcp_flags.ack {
                    // This is a connection response (SYN-ACK)
                    if let Some(connection) = tcp_connections.get_mut(&reverse_key) {
                        // Update the connection with this packet
                        connection.packet_indices.push(idx);
                        connection.syn_ack_seen = true;
                        connection.last_time = packet.timestamp;
                    } else {
                        // Sometimes we might see SYN-ACK without seeing the initial SYN
                        // Create a new connection
                        let connection = TcpConnection {
                            src_ip: dst_ip, // Reverse, because this is the responder
                            dst_ip: src_ip,
                            src_port: dst_port,
                            dst_port: src_port,
                            packet_indices: vec![idx],
                            syn_seen: true, // Assume SYN was seen
                            syn_ack_seen: true,
                            fin_seen: false,
                            rst_seen: false,
                            start_time: packet.timestamp,
                            last_time: packet.timestamp,
                        };
                        
                        tcp_connections.insert(reverse_key, connection);
                    }
                }
                // Check if this is a FIN or RST packet (connection termination)
                else if tcp_flags.fin || tcp_flags.rst {
                    // Check both directions for existing connection
                    if let Some(connection) = tcp_connections.get_mut(&forward_key) {
                        // Update the connection with this packet
                        connection.packet_indices.push(idx);
                        if tcp_flags.fin { connection.fin_seen = true; }
                        if tcp_flags.rst { connection.rst_seen = true; }
                        connection.last_time = packet.timestamp;
                    } else if let Some(connection) = tcp_connections.get_mut(&reverse_key) {
                        // Update the connection with this packet
                        connection.packet_indices.push(idx);
                        if tcp_flags.fin { connection.fin_seen = true; }
                        if tcp_flags.rst { connection.rst_seen = true; }
                        connection.last_time = packet.timestamp;
                    } else {
                        // This is a FIN or RST without seeing the connection setup
                        // Create a partial connection record
                        let connection = TcpConnection {
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            packet_indices: vec![idx],
                            syn_seen: false,
                            syn_ack_seen: false,
                            fin_seen: tcp_flags.fin,
                            rst_seen: tcp_flags.rst,
                            start_time: packet.timestamp,
                            last_time: packet.timestamp,
                        };
                        
                        tcp_connections.insert(forward_key, connection);
                    }
                }
                // For all other TCP packets
                else {
                    // Check both directions for existing connection
                    if let Some(connection) = tcp_connections.get_mut(&forward_key) {
                        // Update the connection with this packet
                        connection.packet_indices.push(idx);
                        connection.last_time = packet.timestamp;
                    } else if let Some(connection) = tcp_connections.get_mut(&reverse_key) {
                        // Update the connection with this packet
                        connection.packet_indices.push(idx);
                        connection.last_time = packet.timestamp;
                    } else {
                        // This is a data packet without seeing the connection setup
                        // Create a partial connection record
                        let connection = TcpConnection {
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            packet_indices: vec![idx],
                            syn_seen: false,
                            syn_ack_seen: false,
                            fin_seen: false,
                            rst_seen: false,
                            start_time: packet.timestamp,
                            last_time: packet.timestamp,
                        };
                        
                        tcp_connections.insert(forward_key, connection);
                    }
                }
            }
        }
        
        // Second pass: Combine fragmented TCP connections
        // Sometimes we might have multiple connection objects for the same logical TCP connection
        // (e.g., if the initial SYN was missed, or if there are port changes)
        let mut merged_connections: HashMap<String, TcpConnection> = HashMap::new();
        let mut processed_keys = Vec::new();
        
        for (key, conn) in tcp_connections.iter() {
            if processed_keys.contains(key) {
                continue; // Skip already processed connections
            }
            
            let ip_pair_key = format!("{:?}-{:?}", conn.src_ip, conn.dst_ip);
            let reverse_ip_pair_key = format!("{:?}-{:?}", conn.dst_ip, conn.src_ip);
            
            let mut merged_conn = conn.clone();
            processed_keys.push(key.clone());
            
            // Look for related connections with the same IP pair
            for (other_key, other_conn) in tcp_connections.iter() {
                if processed_keys.contains(other_key) || other_key == key {
                    continue; // Skip already processed connections and self
                }
                
                let other_ip_pair_key = format!("{:?}-{:?}", other_conn.src_ip, other_conn.dst_ip);
                
                // If this connection shares the same IP pair, merge it
                if other_ip_pair_key == ip_pair_key || other_ip_pair_key == reverse_ip_pair_key {
                    // Found a related connection, merge it
                    merged_conn.packet_indices.extend(other_conn.packet_indices.clone());
                    merged_conn.syn_seen = merged_conn.syn_seen || other_conn.syn_seen;
                    merged_conn.syn_ack_seen = merged_conn.syn_ack_seen || other_conn.syn_ack_seen;
                    merged_conn.fin_seen = merged_conn.fin_seen || other_conn.fin_seen;
                    merged_conn.rst_seen = merged_conn.rst_seen || other_conn.rst_seen;
                    merged_conn.start_time = merged_conn.start_time.min(other_conn.start_time);
                    merged_conn.last_time = merged_conn.last_time.max(other_conn.last_time);
                    
                    processed_keys.push(other_key.clone());
                }
            }
            
            // Store the merged connection
            let merged_key = format!("{:?}-{:?}-{}-{}", 
                                    merged_conn.src_ip, merged_conn.dst_ip,
                                    merged_conn.src_port, merged_conn.dst_port);
            merged_connections.insert(merged_key, merged_conn);
        }
        
        // Convert TCP connections to calls
        for (_, conn) in merged_connections {
            // Sort packet indices by timestamp
            let mut sorted_indices = conn.packet_indices.clone();
            sorted_indices.sort_by(|&a, &b| {
                packets[a].timestamp.partial_cmp(&packets[b].timestamp)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            
            // Create a Call object
            calls.push(Call {
                id: format!("{:?}-{:?}-{}-{}-{:?}", 
                          conn.src_ip, conn.dst_ip, 
                          conn.src_port, conn.dst_port, 
                          Protocol::TCP),
                start_time: conn.start_time,
                end_time: Some(conn.last_time),
                src_ip: conn.src_ip,
                dst_ip: conn.dst_ip,
                src_port: conn.src_port,
                dst_port: conn.dst_port,
                protocol: Protocol::TCP,
                packets: sorted_indices,
                sip_call_id: None,
                rtp_ssrc: None,
            });
        }
        
        // Handle non-TCP packets
        let mut non_tcp_flows: HashMap<String, Vec<usize>> = HashMap::new();
        
        for (idx, packet) in packets.iter().enumerate() {
            // Skip TCP packets (already handled)
            if packet.protocol == Protocol::TCP {
                continue;
            }
            
            // We need IP addresses and ports
            if let (Some(src_ip), Some(dst_ip), Some(src_port), Some(dst_port)) = 
               (packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port) 
            {
                // For UDP (and other bidirectional protocols), create a canonical flow ID
                let flow_key = if packet.protocol == Protocol::UDP || packet.protocol == Protocol::RTP {
                    // Create a bidirectional flow key (same in both directions)
                    let (ip1, ip2, port1, port2) = if format!("{:?}", src_ip) < format!("{:?}", dst_ip) {
                        (src_ip, dst_ip, src_port, dst_port)
                    } else if format!("{:?}", src_ip) > format!("{:?}", dst_ip) {
                        (dst_ip, src_ip, dst_port, src_port)
                    } else {
                        // IPs are equal, sort by port
                        if src_port <= dst_port {
                            (src_ip, dst_ip, src_port, dst_port)
                        } else {
                            (dst_ip, src_ip, dst_port, src_port)
                        }
                    };
                    
                    format!("{:?}-{:?}-{}-{}-{:?}", ip1, ip2, port1, port2, packet.protocol)
                } else {
                    // For other protocols, use directional flow ID
                    format!("{:?}-{:?}-{}-{}-{:?}", src_ip, dst_ip, src_port, dst_port, packet.protocol)
                };
                
                // Add packet to the flow
                non_tcp_flows.entry(flow_key).or_insert_with(Vec::new).push(idx);
            }
        }
        
        // Convert non-TCP flows to calls
        for (flow_key, packet_indices) in non_tcp_flows {
            if packet_indices.is_empty() {
                continue;
            }
            
            // Sort packet indices by timestamp
            let mut sorted_indices = packet_indices.clone();
            sorted_indices.sort_by(|&a, &b| {
                packets[a].timestamp.partial_cmp(&packets[b].timestamp)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            
            let first_packet = &packets[sorted_indices[0]];
            let last_packet = &packets[*sorted_indices.last().unwrap()];
            
            // We should always have these, but check anyway
            if let (Some(src_ip), Some(dst_ip), Some(src_port), Some(dst_port)) = 
               (first_packet.src_ip, first_packet.dst_ip, first_packet.src_port, first_packet.dst_port) 
            {
                calls.push(Call {
                    id: flow_key,
                    start_time: first_packet.timestamp,
                    end_time: Some(last_packet.timestamp),
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol: first_packet.protocol.clone(),
                    packets: sorted_indices,
                    sip_call_id: None,
                    rtp_ssrc: None,
                });
            }
        }
        
        calls
    }
}