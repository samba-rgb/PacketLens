use crate::models::{PcapData, Protocol};
use crossterm::{
    event::{self, KeyCode},
    execute,
    ExecutableCommand,
    terminal::{enable_raw_mode, disable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, List, ListItem, Paragraph, Tabs, Wrap},
    Terminal,
};
use std::{
    io::{self, Stdout},
    time::{Duration, Instant},
};

// Define the Tui struct
pub struct Tui {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    pcap_data: PcapData,
    should_quit: bool,
    selected_tab: usize,
    selected_packet: Option<usize>,
    selected_call: Option<usize>,
    call_list_offset: usize, // Track scrolling position for calls list
    packet_list_offset: usize, // Track scrolling position for packets list
}

pub struct PcapDataView<'a> {
    pcap_data: &'a PcapData,
    selected_call: Option<usize>,
    call_list_offset: usize,
    packet_list_offset: usize,
}

impl<'a> PcapDataView<'a> {
    pub fn new(pcap_data: &'a PcapData, selected_call: Option<usize>, call_list_offset: usize, packet_list_offset: usize) -> Self {
        Self { 
            pcap_data,
            selected_call,
            call_list_offset,
            packet_list_offset,
        }
    }
}

impl Tui {
    pub fn new(pcap_data: PcapData) -> Result<Self, io::Error> {
        // Setup terminal
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        stdout.execute(EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;

        Ok(Self {
            terminal,
            pcap_data,
            should_quit: false,
            selected_tab: 0,
            selected_packet: None,
            selected_call: None,
            call_list_offset: 0,
            packet_list_offset: 0,
        })
    }

    pub fn run(&mut self) -> Result<(), io::Error> {
        let tick_rate = Duration::from_millis(250);
        let mut last_tick = Instant::now();
        
        // Main event loop
        while !self.should_quit {
            // Create a clone of the data we need for rendering to avoid borrowing conflicts
            let selected_tab = self.selected_tab;
            let selected_packet = self.selected_packet;
            let selected_call = self.selected_call;
            let pcap_data_view = PcapDataView::new(
                &self.pcap_data, 
                selected_call, 
                self.call_list_offset, 
                self.packet_list_offset
            );
            
            // Draw UI with the cloned data
            // Use a render function closure that avoids capturing self
            self.terminal.draw(|f| {
                // Create tabs
                let size = f.size();
                let tabs = Tabs::new(vec!["Summary", "Calls", "Call Flow", "Packets", "Details"]
                    .iter()
                    .map(|t| Span::styled(*t, Style::default()))
                    .collect())
                    .select(selected_tab)
                    .block(Block::default().title("PacketLens").borders(Borders::ALL))
                    .style(Style::default())
                    .highlight_style(Style::default().add_modifier(Modifier::BOLD));
                    
                // Create main layout
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .margin(1)
                    .constraints([
                        Constraint::Length(3),
                        Constraint::Min(0),
                    ].as_ref())
                    .split(size);
                    
                f.render_widget(tabs, chunks[0]);
                
                // Use standalone render functions that don't require self
                match selected_tab {
                    0 => render_overview(f, chunks[1], &pcap_data_view),         // Summary tab
                    1 => render_calls(f, chunks[1], &pcap_data_view),            // Calls tab
                    2 => render_call_flow(f, chunks[1], &pcap_data_view),        // Call Flow tab
                    3 => render_packets(f, chunks[1], &pcap_data_view, selected_packet), // Packets tab
                    4 => render_packet_details(f, chunks[1], &pcap_data_view, selected_packet), // Details tab
                    _ => {},
                }
            })?;
            
            // Event handling with timeout
            let timeout = tick_rate
                .checked_sub(last_tick.elapsed())
                .unwrap_or_else(|| Duration::from_secs(0));
                
            if crossterm::event::poll(timeout)? {
                if let event::Event::Key(key) = event::read()? {
                    self.handle_key_event(key);
                }
            }
            
            if last_tick.elapsed() >= tick_rate {
                last_tick = Instant::now();
            }
        }
        
        Ok(())
    }
    
    pub fn cleanup(&mut self) -> Result<(), io::Error> {
        disable_raw_mode()?;
        execute!(self.terminal.backend_mut(), LeaveAlternateScreen)?;
        Ok(())
    }

    fn handle_key_event(&mut self, key_event: event::KeyEvent) {
        match key_event.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
            },
            KeyCode::Tab => {
                // Cycle through tabs: Summary -> Calls -> Call Flow -> Packets -> Details -> Summary
                self.selected_tab = (self.selected_tab + 1) % 5;
            },
            KeyCode::Char('1') => self.selected_tab = 0, // Summary tab
            KeyCode::Char('2') => self.selected_tab = 1, // Calls tab
            KeyCode::Char('3') => self.selected_tab = 2, // Call Flow tab
            KeyCode::Char('4') => self.selected_tab = 3, // Packets tab
            KeyCode::Char('5') => self.selected_tab = 4, // Details tab
            KeyCode::PageUp => {
                match self.selected_tab {
                    1 => { // Calls tab - scroll up by a page
                        if self.call_list_offset > 0 {
                            // Get approximate page size (number of visible items)
                            let page_size = 10; // This can be adjusted based on actual UI size
                            self.call_list_offset = self.call_list_offset.saturating_sub(page_size);
                        }
                    },
                    3 => { // Packets tab - scroll up by a page
                        if self.packet_list_offset > 0 {
                            let page_size = 10;
                            self.packet_list_offset = self.packet_list_offset.saturating_sub(page_size);
                        }
                    },
                    _ => {}
                }
            },
            KeyCode::PageDown => {
                match self.selected_tab {
                    1 => { // Calls tab - scroll down by a page
                        let page_size = 10;
                        let max_offset = self.pcap_data.calls.len().saturating_sub(1);
                        if self.call_list_offset + page_size < max_offset {
                            self.call_list_offset += page_size;
                        } else {
                            self.call_list_offset = max_offset;
                        }
                    },
                    3 => { // Packets tab - scroll down by a page
                        let page_size = 10;
                        let max_offset = self.pcap_data.packets.len().saturating_sub(1);
                        if self.packet_list_offset + page_size < max_offset {
                            self.packet_list_offset += page_size;
                        } else {
                            self.packet_list_offset = max_offset;
                        }
                    },
                    _ => {}
                }
            },
            KeyCode::Up => {
                match self.selected_tab {
                    1 => { // Calls tab
                        if let Some(selected) = self.selected_call {
                            if selected > 0 {
                                // Move selection up
                                self.selected_call = Some(selected - 1);
                                
                                // Adjust scroll position if needed
                                if selected <= self.call_list_offset {
                                    self.call_list_offset = self.call_list_offset.saturating_sub(1);
                                }
                            }
                        } else if !self.pcap_data.calls.is_empty() {
                            self.selected_call = Some(0);
                        }
                    },
                    2 => { // Call Flow tab - also handle navigation when in call flow
                        if let Some(selected) = self.selected_call {
                            if selected > 0 {
                                self.selected_call = Some(selected - 1);
                            }
                        }
                    },
                    3 => { // Packets tab
                        if let Some(selected) = self.selected_packet {
                            if selected > 0 {
                                // Move selection up
                                self.selected_packet = Some(selected - 1);
                                
                                // Adjust scroll position if needed
                                if selected <= self.packet_list_offset {
                                    self.packet_list_offset = self.packet_list_offset.saturating_sub(1);
                                }
                            }
                        } else if !self.pcap_data.packets.is_empty() {
                            self.selected_packet = Some(0);
                        }
                    },
                    _ => {}
                }
            },
            KeyCode::Down => {
                match self.selected_tab {
                    1 => { // Calls tab
                        if let Some(selected) = self.selected_call {
                            if selected < self.pcap_data.calls.len() - 1 {
                                // Move selection down
                                self.selected_call = Some(selected + 1);
                                
                                // Adjust scroll position if needed
                                // Assuming visible_area is the number of visible items in the list
                                let visible_area = 10; // This can be adjusted based on actual UI size
                                if selected >= self.call_list_offset + visible_area - 1 {
                                    self.call_list_offset += 1;
                                }
                            }
                        } else if !self.pcap_data.calls.is_empty() {
                            self.selected_call = Some(0);
                        }
                    },
                    2 => { // Call Flow tab - also handle navigation when in call flow
                        if let Some(selected) = self.selected_call {
                            if selected < self.pcap_data.calls.len() - 1 {
                                self.selected_call = Some(selected + 1);
                            }
                        }
                    },
                    3 => { // Packets tab
                        if let Some(selected) = self.selected_packet {
                            if selected < self.pcap_data.packets.len() - 1 {
                                // Move selection down
                                self.selected_packet = Some(selected + 1);
                                
                                // Adjust scroll position if needed
                                let visible_area = 10;
                                if selected >= self.packet_list_offset + visible_area - 1 {
                                    self.packet_list_offset += 1;
                                }
                            }
                        } else if !self.pcap_data.packets.is_empty() {
                            self.selected_packet = Some(0);
                        }
                    },
                    _ => {}
                }
            },
            KeyCode::Enter => {
                // When in Calls tab, pressing Enter will switch to Call Flow tab with the selected call
                if self.selected_tab == 1 && self.selected_call.is_some() {
                    self.selected_tab = 2; // Switch to Call Flow tab
                }
                // When in Packets tab, pressing Enter will switch to Details tab with the selected packet
                else if self.selected_tab == 3 && self.selected_packet.is_some() {
                    self.selected_tab = 4; // Switch to Details tab
                }
                // When in Call Flow tab, pressing Enter will go back to Calls list
                else if self.selected_tab == 2 {
                    self.selected_tab = 1; // Switch to Calls tab
                }
            },
            KeyCode::Backspace => {
                // Go back from details views to selection views
                match self.selected_tab {
                    2 => self.selected_tab = 1, // Call Flow -> Calls
                    4 => self.selected_tab = 3, // Packet Details -> Packets
                    _ => {}
                }
            },
            // Export call data when 'e' is pressed in call flow view
            KeyCode::Char('e') => {
                if self.selected_tab == 2 && self.selected_call.is_some() {
                    self.export_call_data().unwrap_or_else(|e| {
                        // In a real application, you would display this error to the user
                        eprintln!("Error exporting call data: {}", e);
                    });
                }
            },
            // Shortcut keys for tabs
            KeyCode::Char('s') => self.selected_tab = 0, // Summary tab
            KeyCode::Char('c') => self.selected_tab = 1, // Calls tab
            KeyCode::Char('f') => self.selected_tab = 2, // Call Flow tab
            KeyCode::Char('p') => self.selected_tab = 3, // Packets tab
            KeyCode::Char('d') => self.selected_tab = 4, // Details tab
            // Additional convenience keys
            KeyCode::Left => {
                // In Call Flow, go back to calls list
                if self.selected_tab == 2 {
                    self.selected_tab = 1;
                } 
                // In Packet Details, go back to packets list
                else if self.selected_tab == 4 {
                    self.selected_tab = 3;
                }
            },
            KeyCode::Right => {
                // From calls list, show the call flow if a call is selected
                if self.selected_tab == 1 && self.selected_call.is_some() {
                    self.selected_tab = 2;
                }
                // From packets list, show packet details if a packet is selected
                else if self.selected_tab == 3 && self.selected_packet.is_some() {
                    self.selected_tab = 4;
                }
            },
            _ => {}
        }
    }

    // Function to export raw call data to a text file for debugging
    fn export_call_data(&self) -> Result<(), io::Error> {
        if let Some(call_idx) = self.selected_call {
            if call_idx < self.pcap_data.calls.len() {
                let call = &self.pcap_data.calls[call_idx];
                
                // Create a new file for this call
                let filename = format!("call_{}_debug.txt", call.id);
                let mut file = std::fs::File::create(&filename)?;
                use std::io::Write;
                
                // Debug representation of the entire call struct
                writeln!(file, "{:#?}", call)?;
                
                // Export connection summary information
                writeln!(file, "\n===== CONNECTION SUMMARY =====\n")?;
                writeln!(file, "Protocol: {:?}", call.protocol)?;
                writeln!(file, "Source: {}:{}", call.src_ip, call.src_port)?;
                writeln!(file, "Destination: {}:{}", call.dst_ip, call.dst_port)?;
                writeln!(file, "Start time: {}", call.start_time)?;
                writeln!(file, "End time: {:?}", call.end_time)?;
                writeln!(file, "Duration: {} seconds", call.end_time.unwrap_or(call.start_time) - call.start_time)?;
                writeln!(file, "Total packets: {}", call.packets.len())?;
                
                // Export all packets in this call
                writeln!(file, "\n\n===== RAW PACKET DATA =====\n")?;
                
                // First check if this is a TCP connection and report connection state
                if call.protocol == Protocol::TCP {
                    // Analyze TCP connection state
                    let mut has_syn = false;
                    let mut has_syn_ack = false;
                    let mut has_fin = false;
                    let mut has_rst = false;
                    
                    // Report TCP connection state based on flags
                    for &packet_idx in &call.packets {
                        if packet_idx < self.pcap_data.packets.len() {
                            let packet = &self.pcap_data.packets[packet_idx];
                            if let Some(flags) = packet.tcp_flags {
                                if flags.syn && !flags.ack {
                                    has_syn = true;
                                }
                                if flags.syn && flags.ack {
                                    has_syn_ack = true;
                                }
                                if flags.fin {
                                    has_fin = true;
                                }
                                if flags.rst {
                                    has_rst = true;
                                }
                            }
                        }
                    }
                    
                    writeln!(file, "TCP Connection State:")?;
                    writeln!(file, "  SYN packet found: {}", has_syn)?;
                    writeln!(file, "  SYN+ACK packet found: {}", has_syn_ack)?;
                    writeln!(file, "  FIN packet found: {}", has_fin)?;
                    writeln!(file, "  RST packet found: {}", has_rst)?;
                    writeln!(file, "  Handshake complete: {}", has_syn && has_syn_ack)?;
                    writeln!(file, "  Connection terminated by: {}", 
                        if has_rst { "RST (abrupt)" } 
                        else if has_fin { "FIN (graceful)" } 
                        else { "Unknown (capture may be incomplete)" }
                    )?;
                    writeln!(file, "")?;
                }
                
                for (i, &packet_idx) in call.packets.iter().enumerate() {
                    if packet_idx < self.pcap_data.packets.len() {
                        let packet = &self.pcap_data.packets[packet_idx];
                        
                        // Debug representation of the packet struct
                        writeln!(file, "----- Packet {} (Index: {}) -----", i + 1, packet_idx)?;
                        
                        // Show TCP flags if available
                        if let Some(flags) = &packet.tcp_flags {
                            let flags_str = flags.to_string();
                            writeln!(file, "TCP Flags: {}", flags_str)?;
                            
                            // Determine packet direction
                            let direction = if packet.src_ip == Some(call.src_ip) && packet.src_port == Some(call.src_port) {
                                "Client → Server"
                            } else {
                                "Server → Client"
                            };
                            
                            writeln!(file, "Direction: {}", direction)?;
                        }
                        
                        // Write relative timestamp
                        let relative_time = if i > 0 {
                            packet.timestamp - self.pcap_data.packets[call.packets[0]].timestamp
                        } else {
                            0.0
                        };
                        writeln!(file, "Time: {:.6}s (+{:.6}s)", packet.timestamp, relative_time)?;
                        
                        // Full packet debug info
                        writeln!(file, "{:#?}", packet)?;
                        writeln!(file, "")?;
                    }
                }
                
                // Notify the user that the file was created
                eprintln!("Raw call data exported to {}", filename);
                return Ok(());
            }
        }
        
        // If we got here, there was no selected call
        Err(io::Error::new(io::ErrorKind::Other, "No call selected"))
    }
}

// Function to render UI components without having to borrow self
fn render_call_flow(f: &mut Frame, area: Rect, pcap_data_view: &PcapDataView) {
    // Check if there are any calls
    if pcap_data_view.pcap_data.calls.is_empty() {
        let message = Paragraph::new("No calls found in this PCAP file")
            .block(Block::default().title("Call Flow").borders(Borders::ALL))
            .alignment(Alignment::Center);
            
        f.render_widget(message, area);
        return;
    }

    // Use the selected call if there is one, or the first call if none selected
    let call_idx = pcap_data_view.selected_call.unwrap_or(0);
    
    // Make sure the selected call index is valid
    if call_idx >= pcap_data_view.pcap_data.calls.len() {
        let message = Paragraph::new("Invalid call selection")
            .block(Block::default().title("Call Flow").borders(Borders::ALL))
            .alignment(Alignment::Center);
            
        f.render_widget(message, area);
        return;
    }
    
    let call = &pcap_data_view.pcap_data.calls[call_idx];
    
    // Create a block for the call flow visualization
    let block = Block::default()
        .title(format!("Call Flow for Call ID: {} (Call {})", call.id, call_idx + 1))
        .borders(Borders::ALL);
    
    let inner_area = block.inner(area);
    f.render_widget(block, area);
    
    // Split the inner area into two main sections
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6),  // Call Summary section
            Constraint::Min(0),     // Flow visualization section
        ])
        .split(inner_area);
    
    // ======== CALL SUMMARY SECTION ========
    let summary_block = Block::default()
        .title("Call Summary")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
        
    let summary_area = summary_block.inner(chunks[0]);
    f.render_widget(summary_block, chunks[0]);
    
    // Format the summary information
    let duration_str = if let Some(end_time) = call.end_time {
        format!("{:.6}s", end_time - call.start_time)
    } else {
        "ongoing".to_string()
    };
    
    let summary_text = vec![
        Line::from(vec![
            Span::styled("Protocol: ", Style::default().fg(Color::Yellow)),
            Span::styled(format!("{:?}", call.protocol), Style::default().fg(Color::Green))
        ]),
        Line::from(vec![
            Span::styled("Source: ", Style::default().fg(Color::Yellow)),
            Span::styled(format!("{}:{}", call.src_ip, call.src_port), Style::default().fg(Color::Green))
        ]),
        Line::from(vec![
            Span::styled("Destination: ", Style::default().fg(Color::Yellow)),
            Span::styled(format!("{}:{}", call.dst_ip, call.dst_port), Style::default().fg(Color::Blue))
        ]),
        Line::from(vec![
            Span::styled("Duration: ", Style::default().fg(Color::Yellow)),
            Span::styled(duration_str, Style::default())
        ]),
        Line::from(vec![
            Span::styled("Packets: ", Style::default().fg(Color::Yellow)),
            Span::styled(format!("{}", call.packets.len()), Style::default())
        ]),
    ];
    
    let summary_widget = Paragraph::new(summary_text)
        .style(Style::default())
        .alignment(Alignment::Left);
        
    f.render_widget(summary_widget, summary_area);
    
    // ======== FLOW VISUALIZATION SECTION ========
    let flow_block = Block::default()
        .title("Flow (Scrollable)")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
        
    let flow_area = flow_block.inner(chunks[1]);
    f.render_widget(flow_block, chunks[1]);
    
    // Render the TCP flow visualization
    // Split the flow area into source and destination columns
    let flow_columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(45),  // Source column
            Constraint::Percentage(10),  // Middle column for arrows
            Constraint::Percentage(45),  // Destination column
        ])
        .split(flow_area);
    
    // Render column headers
    let source_header = format!("Source (Client: {}:{})", 
        format!("{}...", call.src_ip.to_string().chars().take(10).collect::<String>()), 
        call.src_port
    );
    
    let dest_header = format!("Destination (Server: {}:{})",
        format!("{}...", call.dst_ip.to_string().chars().take(10).collect::<String>()), 
        call.dst_port
    );
    
    let source_header_widget = Paragraph::new(source_header)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .alignment(Alignment::Left);
        
    let dest_header_widget = Paragraph::new(dest_header)
        .style(Style::default().fg(Color::Blue).add_modifier(Modifier::BOLD))
        .alignment(Alignment::Right);
        
    // Render header separator line
    let header_separator = Paragraph::new(" ────────────────────────────────────────────────────────────────────────────────────────────")
        .style(Style::default().fg(Color::DarkGray));
        
    f.render_widget(source_header_widget, flow_columns[0]);
    f.render_widget(dest_header_widget, flow_columns[2]);
    
    // Render the separator line below the headers
    let separator_area = Rect {
        x: flow_area.x,
        y: flow_area.y + 1,
        width: flow_area.width,
        height: 1,
    };
    f.render_widget(header_separator, separator_area);
    
    // Determine if the TCP handshake was captured
    let mut has_syn = false;
    let mut has_syn_ack = false;
    let mut _has_handshake_ack = false;
    
    for &packet_idx in &call.packets {
        if packet_idx < pcap_data_view.pcap_data.packets.len() {
            let packet = &pcap_data_view.pcap_data.packets[packet_idx];
            if let Some(flags) = &packet.tcp_flags {
                if flags.syn && !flags.ack {
                    has_syn = true;
                } else if flags.syn && flags.ack {
                    has_syn_ack = true;
                } else if flags.ack && !flags.syn && !flags.fin && !flags.rst && has_syn && has_syn_ack {
                    _has_handshake_ack = true;
                }
            }
        }
    }
    
    // Create the list of message lines to display in the flow
    let mut flow_lines = Vec::new();
    
    // Show if handshake was missing from capture
    if !has_syn || !has_syn_ack {
        flow_lines.push(Line::from(Span::styled(
            "   (Handshake not seen in capture — SYN / SYN+ACK / ACK likely happened earlier)",
            Style::default().fg(Color::DarkGray)
        )));
        flow_lines.push(Line::from(""));
    }
    
    // Add captured exchange header
    flow_lines.push(Line::from(Span::styled(
        "   --- Captured Exchange ---",
        Style::default().fg(Color::Yellow)
    )));
    flow_lines.push(Line::from(""));
    
    // Create the list of packet exchanges
    for (i, &packet_idx) in call.packets.iter().enumerate() {
        if packet_idx < pcap_data_view.pcap_data.packets.len() {
            let packet = &pcap_data_view.pcap_data.packets[packet_idx];
            
            // Determine if packet is from client to server or vice versa
            let is_client_to_server = packet.src_ip == Some(call.src_ip) && 
                                     packet.src_port == Some(call.src_port);
            
            // Format the packet flags for display - Define flags_str here to ensure it's available in scope
            let flags_str = if let Some(flags) = &packet.tcp_flags {
                let mut flags_vec = Vec::new();
                if flags.syn { flags_vec.push("SYN"); }
                if flags.ack { flags_vec.push("ACK"); }
                if flags.fin { flags_vec.push("FIN"); }
                if flags.rst { flags_vec.push("RST"); }
                if flags.psh { flags_vec.push("PSH"); }
                if flags.urg { flags_vec.push("URG"); }
                
                if flags_vec.is_empty() { 
                    String::new()
                } else { 
                    flags_vec.join(" ") 
                }
            } else {
                String::new()
            };
            
            // Create line numbers and spacing
            let line_num = format!("   {}.  ", i + 1);
            
            if is_client_to_server {
                // Client to server packet display
                flow_lines.push(Line::from(vec![
                    Span::styled(line_num, Style::default().fg(Color::DarkGray)),
                    Span::styled(format!(", {}", flags_str), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                    Span::styled("  ", Style::default()),
                    Span::styled("------------------------------------->  ", Style::default().fg(Color::DarkGray)),
                ]));
                
                // Add packet details below
                flow_lines.push(Line::from(vec![
                    Span::styled("         (Packet ", Style::default().fg(Color::DarkGray)),
                    Span::styled(format!("{}", packet_idx), Style::default().fg(Color::Yellow)),
                    Span::styled(format!(", Time: {:.6}s, Client → Server", packet.timestamp), Style::default().fg(Color::DarkGray)),
                    if flags_str.is_empty() { 
                        Span::raw("") 
                    } else { 
                        Span::styled(format!(", {}", flags_str), Style::default().fg(Color::Green)) 
                    },
                    Span::styled(")", Style::default().fg(Color::DarkGray)),
                ]));
            } else {
                // Server to client packet display
                flow_lines.push(Line::from(vec![
                    Span::styled("                                               ", Style::default()),
                    Span::styled(line_num, Style::default().fg(Color::DarkGray)),
                    Span::styled(format!(", {}", flags_str), Style::default().fg(Color::Blue).add_modifier(Modifier::BOLD)),
                ]));
                
                flow_lines.push(Line::from(vec![
                    Span::styled("                                   ", Style::default()),
                    Span::styled("<-------------------------------------", Style::default().fg(Color::DarkGray)),
                ]));
                
                // Add packet details below
                flow_lines.push(Line::from(vec![
                    Span::styled("         (Packet ", Style::default().fg(Color::DarkGray)),
                    Span::styled(format!("{}", packet_idx), Style::default().fg(Color::Yellow)),
                    Span::styled(format!(", Time: {:.6}s, Server → Client", packet.timestamp), Style::default().fg(Color::DarkGray)),
                    if flags_str.is_empty() { 
                        Span::raw("") 
                    } else { 
                        Span::styled(format!(", {}", flags_str), Style::default().fg(Color::Blue)) 
                    },
                    Span::styled(")", Style::default().fg(Color::DarkGray)),
                ]));
            }
            
            // Add some spacing between packets
            flow_lines.push(Line::from(""));
        }
    }
    
    // Add end of capture marker
    flow_lines.push(Line::from(Span::styled(
        "   --- End of capture ---",
        Style::default().fg(Color::Yellow)
    )));
    
    // Create the scrollable paragraph with all flow lines
    let flow_text = Paragraph::new(flow_lines)
        .scroll((0, 0)) // This would be adjustable with scrolling controls
        .style(Style::default());
        
    f.render_widget(flow_text, Rect {
        x: flow_area.x,
        y: flow_area.y + 2, // Start below the header
        width: flow_area.width,
        height: flow_area.height.saturating_sub(2),
    });
    
    // Add help text at the bottom if there's room
    if area.height > 10 {
        let help_area = Rect {
            x: area.x,
            y: area.y + area.height - 2,
            width: area.width,
            height: 1,
        };
        
        let help_text = "↑/↓: Scroll flow | Tab: Change view | Enter: Back to call list";
        let help_widget = Paragraph::new(help_text)
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center);
            
        f.render_widget(help_widget, help_area);
    }
}

fn render_calls(f: &mut Frame, area: Rect, pcap_data_view: &PcapDataView) {
    // If there are no calls, display a message
    if pcap_data_view.pcap_data.calls.is_empty() {
        let message = Paragraph::new("No calls found in this PCAP file")
            .block(Block::default().title("Calls").borders(Borders::ALL))
            .alignment(Alignment::Center);
            
        f.render_widget(message, area);
        return;
    }
    
    // Create a header block
    let header_block = Block::default()
        .borders(Borders::ALL)
        .title(format!("Calls ({})", pcap_data_view.pcap_data.calls.len()));
    
    // Calculate the content area
    let inner_area = header_block.inner(area);
    f.render_widget(header_block, area);
    
    // Split the area into header and list sections
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),  // Header
            Constraint::Min(3),     // List
            Constraint::Length(1),  // Help text
        ])
        .split(inner_area);
    
    // Create the column headers
    let header_text = " #  │ Proto  │            Source            →           Destination          │  Duration  │ Pkts ";
    let header = Paragraph::new(header_text)
        .style(Style::default().add_modifier(Modifier::BOLD))
        .block(Block::default().borders(Borders::BOTTOM));
    
    f.render_widget(header, chunks[0]);
    
    // Calculate how many items can be displayed in the visible area
    let list_height = chunks[1].height as usize;
    
    // Ensure the selected item is visible by adjusting the scroll offset
    if let Some(selected) = pcap_data_view.selected_call {
        // If selected item is above the visible area, scroll up
        if selected < pcap_data_view.call_list_offset {
            // In a real implementation, we would update call_list_offset here
            // But since we're working with immutable data, we can only log this condition
        }
        // If selected item is below the visible area, scroll down
        else if selected >= pcap_data_view.call_list_offset + list_height {
            // Same as above - would update call_list_offset in mutable context
        }
    }
    
    // Create list items only for the visible portion based on the scroll offset
    let visible_items: Vec<ListItem> = pcap_data_view.pcap_data.calls
        .iter()
        .enumerate()
        .skip(pcap_data_view.call_list_offset)
        .take(list_height)
        .map(|(i, call)| {
            let protocol = format!("{:?}", call.protocol);
            
            // Format IP addresses to be more readable
            let src = format!("{}:{}", call.src_ip, call.src_port);
            let dst = format!("{}:{}", call.dst_ip, call.dst_port);
            
            // Calculate and format duration
            let duration = if let Some(end_time) = call.end_time {
                format!("{:.3}s", end_time - call.start_time)
            } else {
                "ongoing".to_string()
            };
            
            // Create a formatted string that displays key information about the call
            let content = format!(
                "{:3} │ {:^7} │ {:^30} → {:^30} │ {:^10} │ {:3} pkts", 
                i + 1,
                protocol,
                src.chars().take(30).collect::<String>(),
                dst.chars().take(30).collect::<String>(),
                duration,
                call.packets.len()
            );
            
            // Highlight the selected call with a different background color
            let style = if Some(i) == pcap_data_view.selected_call {
                Style::default().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD)
            } else {
                // Apply different colors based on protocol type
                match call.protocol {
                    Protocol::TCP => Style::default().fg(Color::Green),
                    Protocol::UDP => Style::default().fg(Color::Yellow),
                    Protocol::ICMP => Style::default().fg(Color::Red),
                    _ => Style::default(),
                }
            };
            
            ListItem::new(content).style(style)
        })
        .collect();
    
    // Create the list widget with visible calls
    let calls_list = List::new(visible_items)
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD));
    
    f.render_widget(calls_list, chunks[1]);
    
    // Show scroll indicators if needed
    let has_scroll = pcap_data_view.pcap_data.calls.len() > list_height;
    let scroll_indicator = if has_scroll {
        let scroll_position = pcap_data_view.call_list_offset as f32 / 
                             (pcap_data_view.pcap_data.calls.len() as f32 - list_height as f32);
        
        format!("Scroll: {:.0}%", scroll_position * 100.0)
    } else {
        "".to_string()
    };
    
    // Add help text at the bottom with scroll indicator
    let help_text = format!(
        "↑/↓: Navigate calls | Enter: View call flow | Tab: Switch tabs{}",
        if has_scroll { format!(" | {}", scroll_indicator) } else { "".to_string() }
    );
    
    let help_widget = Paragraph::new(help_text)
        .style(Style::default().fg(Color::DarkGray))
        .alignment(Alignment::Center);
        
    f.render_widget(help_widget, chunks[2]);
}

fn render_packets(f: &mut Frame, area: Rect, pcap_data_view: &PcapDataView, selected_packet: Option<usize>) {
    let items: Vec<ListItem> = pcap_data_view.pcap_data.packets
        .iter()
        .enumerate()
        .map(|(i, packet)| {
            let src_ip_str = packet.src_ip.map_or("Unknown".to_string(), |ip| format!("{}", ip));
            let dst_ip_str = packet.dst_ip.map_or("Unknown".to_string(), |ip| format!("{}", ip));
            
            let content = format!(
                "{:4} | {:15} -> {:15} | {:5} | {} bytes", 
                i + 1,
                src_ip_str,
                dst_ip_str,
                format!("{:?}", packet.protocol),
                packet.length
            );
            
            let style = if Some(i) == selected_packet {
                Style::default().bg(Color::Blue).fg(Color::White)
            } else {
                Style::default()
            };
            
            ListItem::new(content).style(style)
        })
        .collect();
        
    // Add help text at the bottom
    let help_area = Rect {
        x: area.x,
        y: area.y + area.height - 1,
        width: area.width,
        height: 1,
    };
    
    let help_text = "↑/↓: Navigate packets | Enter: View packet details | Tab: Switch tabs";
    let help_widget = Paragraph::new(help_text)
        .style(Style::default().fg(Color::DarkGray))
        .alignment(Alignment::Center);
        
    let list_area = Rect {
        x: area.x,
        y: area.y,
        width: area.width,
        height: area.height - 1,
    };
            
    let list = List::new(items)
        .block(Block::default().title(format!("Packets ({})", pcap_data_view.pcap_data.packets.len())).borders(Borders::ALL))
        .highlight_style(Style::default().add_modifier(Modifier::BOLD));
            
    f.render_widget(list, list_area);
    f.render_widget(help_widget, help_area);
}

fn render_packet_details(f: &mut Frame, area: Rect, pcap_data_view: &PcapDataView, selected_packet: Option<usize>) {
    // Show details of the selected packet if any
    match selected_packet {
        Some(packet_idx) if packet_idx < pcap_data_view.pcap_data.packets.len() => {
            let packet = &pcap_data_view.pcap_data.packets[packet_idx];
            
            // Create a block for packet details
            let block = Block::default()
                .title(format!("Packet Details [{}]", packet_idx + 1))
                .borders(Borders::ALL);
            
            let inner_area = block.inner(area);
            f.render_widget(block, area);
            
            // Format the packet details
            let src_ip = packet.src_ip.map_or("Unknown".to_string(), |ip| ip.to_string());
            let dst_ip = packet.dst_ip.map_or("Unknown".to_string(), |ip| ip.to_string());
            let src_port = packet.src_port.map_or("N/A".to_string(), |p| p.to_string());
            let dst_port = packet.dst_port.map_or("N/A".to_string(), |p| p.to_string());
            
            let mut details = vec![
                format!("Packet Number: {}", packet_idx + 1),
                format!("Timestamp: {:.6}", packet.timestamp),
                format!("Protocol: {:?}", packet.protocol),
                format!("Source: {}:{}", src_ip, src_port),
                format!("Destination: {}:{}", dst_ip, dst_port),
                format!("Length: {} bytes", packet.length),
                "".to_string(),
                "Raw Data (first 64 bytes):".to_string(),
            ];
            
            // Show hexadecimal representation of raw data (first 64 bytes)
            let hex_lines = packet.raw_data.iter()
                .take(64) // Only show first 64 bytes
                .enumerate()
                .fold(String::new(), |mut acc, (i, byte)| {
                    if i % 16 == 0 && i > 0 {
                        acc.push('\n');
                    }
                    acc.push_str(&format!("{:02x} ", byte));
                    acc
                });
                
            details.push(hex_lines);
            
            // Create text lines from details
            let text_lines: Vec<Line> = details.into_iter().map(Line::from).collect();
            
            // Render details paragraph
            let details_widget = Paragraph::new(text_lines)
                .wrap(Wrap { trim: true });
                
            f.render_widget(details_widget, inner_area);
        },
        _ => {
            // No packet selected
            let message = Paragraph::new("No packet selected. Select a packet from the Packets tab first.")
                .block(Block::default().title("Packet Details").borders(Borders::ALL))
                .alignment(Alignment::Center);
                
            f.render_widget(message, area);
        }
    }
}

fn render_overview(f: &mut Frame, area: Rect, pcap_data_view: &PcapDataView) {
    let text = format!(
        "Total Packets: {}\nTotal Flows: {}\nTimestamp Range: {} to {}", 
        pcap_data_view.pcap_data.statistics.total_packets,
        pcap_data_view.pcap_data.statistics.total_calls,
        "Start time", // Placeholder for statistics.start_time
        "End time"    // Placeholder for statistics.end_time
    );
    
    let paragraph = Paragraph::new(text)
        .block(Block::default().title("Overview").borders(Borders::ALL));
        
    f.render_widget(paragraph, area);
}