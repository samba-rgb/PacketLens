use std::net::IpAddr;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Packet {
    pub timestamp: f64,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub length: usize,
    pub raw_data: Vec<u8>,
    pub tcp_flags: Option<TcpFlags>, // Added TCP flags
}

#[derive(Debug, Clone, Copy)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

impl TcpFlags {
    pub fn new() -> Self {
        Self {
            fin: false,
            syn: false,
            rst: false,
            psh: false,
            ack: false,
            urg: false,
            ece: false,
            cwr: false,
        }
    }
    
    pub fn from_byte(flags_byte: u8) -> Self {
        Self {
            fin: (flags_byte & 0b00000001) != 0,
            syn: (flags_byte & 0b00000010) != 0,
            rst: (flags_byte & 0b00000100) != 0,
            psh: (flags_byte & 0b00001000) != 0,
            ack: (flags_byte & 0b00010000) != 0,
            urg: (flags_byte & 0b00100000) != 0,
            ece: (flags_byte & 0b01000000) != 0,
            cwr: (flags_byte & 0b10000000) != 0,
        }
    }
}

impl ToString for TcpFlags {
    fn to_string(&self) -> String {
        let mut flags = Vec::new();
        if self.fin { flags.push("FIN"); }
        if self.syn { flags.push("SYN"); }
        if self.rst { flags.push("RST"); }
        if self.psh { flags.push("PSH"); }
        if self.ack { flags.push("ACK"); }
        if self.urg { flags.push("URG"); }
        if self.ece { flags.push("ECE"); }
        if self.cwr { flags.push("CWR"); }
        
        if flags.is_empty() {
            return "None".to_string();
        }
        
        flags.join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Protocol {
    Ethernet,
    IPv4,
    IPv6,
    TCP,
    UDP,
    ICMP,
    SIP,
    RTP,
    Unknown(u8),
}

#[derive(Debug, Clone)]
pub struct Call {
    pub id: String,
    pub start_time: f64,
    pub end_time: Option<f64>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub packets: Vec<usize>, // Indices to packets in the main collection
    pub sip_call_id: Option<String>,
    pub rtp_ssrc: Option<u32>,
}

#[derive(Debug)]
pub struct PcapData {
    pub packets: Vec<Packet>,
    pub calls: Vec<Call>,
    pub statistics: Statistics,
}

#[derive(Debug, Default)]
pub struct Statistics {
    pub total_packets: usize,
    pub total_bytes: usize,
    pub protocol_counts: HashMap<Protocol, usize>,
    pub total_calls: usize,
    pub capture_duration: f64,
    
    // TCP statistics
    pub tcp_packet_count: usize,
    pub retransmission_count: usize,
    pub duplicate_ack_count: usize,
    pub zero_window_count: usize,
    pub out_of_order_count: usize,
    pub fast_retrans_count: usize,
    
    // Latency metrics
    pub avg_rtt: f64,         // Average Round Trip Time in ms
    pub min_rtt: f64,         // Minimum Round Trip Time in ms
    pub max_rtt: f64,         // Maximum Round Trip Time in ms
    
    // Jitter metrics (for RTP)
    pub avg_jitter: f64,      // Average jitter in ms
    pub max_jitter: f64,      // Maximum jitter observed in ms
}