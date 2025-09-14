use std::env;
use std::path::PathBuf;
use std::process;

mod models;
mod analyzer;
mod ui;

use crate::analyzer::PacketAnalyzer;
use crate::ui::Tui;

fn main() {
    // Parse CLI arguments for pcap file path
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: packetlens <pcap_file>");
        process::exit(1);
    }
    let pcap_path = PathBuf::from(&args[1]);

    // Check if file exists
    if !pcap_path.exists() {
        eprintln!("Error: PCAP file '{}' not found", pcap_path.display());
        process::exit(1);
    }
    
    println!("PacketLens: Analyzing pcap file: {}", pcap_path.display());
    
    // Analyze the pcap file
    match PacketAnalyzer::analyze_file(&pcap_path) {
        Ok(pcap_data) => {
            println!("Analysis complete. Found {} packets in {} calls/flows.", 
                pcap_data.statistics.total_packets,
                pcap_data.statistics.total_calls);
                
            // Create and run the TUI
            match Tui::new(pcap_data) {
                Ok(mut tui) => {
                    if let Err(err) = tui.run() {
                        eprintln!("Error running TUI: {}", err);
                    }
                    
                    // Clean up terminal before exit
                    if let Err(err) = tui.cleanup() {
                        eprintln!("Error cleaning up TUI: {}", err);
                    }
                }
                Err(err) => {
                    eprintln!("Error initializing TUI: {}", err);
                    process::exit(1);
                }
            }
        }
        Err(err) => {
            eprintln!("Error analyzing pcap file: {}", err);
            process::exit(1);
        }
    }
}
