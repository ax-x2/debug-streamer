mod debug;

use crate::debug::{ConnectionTracker, ConnectionEvent, decode_connection_error, decode_close_error_code, log_timeout_config};
use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;
use debug_streamer::{load_keypair_from_file, new_dummy_x509_certificate};
use log::{error, info};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream,
    ServerConfig, TransportConfig, VarInt,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::select;
use tokio::time::{interval, sleep, timeout};

const ALPN_TURBINE_PROTOCOL: &[u8] = b"solana-turbine";
const ALPN_TPU_PROTOCOL: &[u8] = b"solana-tpu";
const DEFAULT_WAIT_FOR_CHUNK_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_CONNECTION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(300);
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Parser)]
#[command(name = "QUIC Connection Debugger")]
#[command(about = "Debug QUIC connection drops after 1 second")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run as a client connecting to a server
    Client {
        /// Server address to connect to (8002: TVU/Turbine, 8003: TPU, 8004: TPU-Fwd, 8009: SWQOS)
        #[arg(short, long, default_value = "127.0.0.1:8009")]
        server: SocketAddr,

        /// Path to keypair file (optional, will generate if not provided)
        #[arg(short, long)]
        keypair: Option<PathBuf>,

        /// Test mode: idle, continuous, burst, heartbeat
        #[arg(short, long, default_value = "heartbeat")]
        mode: String,

        /// Protocol: turbine (8002), tpu (8009/8010), auto (tries both)
        #[arg(short = 'p', long, default_value = "auto")]
        protocol: String,
    },

    /// Run as a server accepting connections
    Server {
        /// Address to listen on
        #[arg(short, long, default_value = "0.0.0.0:8000")]
        listen: SocketAddr,

        /// Path to keypair file (optional, will generate if not provided)
        #[arg(short, long)]
        keypair: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug"))
        .format_timestamp_millis()
        .init();

    println!("{}", "="
        .repeat(80)
        .bright_cyan());
    println!("{}", "QUIC CONNECTION DEBUGGER".bright_cyan().bold());
    println!("{}", "="
        .repeat(80)
        .bright_cyan());

    let cli = Cli::parse();

    match cli.command {
        Commands::Client { server, keypair, mode, protocol } => {
            run_client(server, keypair, mode, protocol).await?;
        }
        Commands::Server { listen, keypair } => {
            run_server(listen, keypair).await?;
        }
    }

    Ok(())
}

async fn run_client(
    server_addr: SocketAddr,
    keypair_path: Option<PathBuf>,
    mode: String,
    protocol: String,
) -> Result<()> {
    info!("{} Starting QUIC client", "[CLIENT]".green().bold());
    info!("Server: {}", server_addr.to_string().cyan());
    info!("Mode: {}", mode.yellow());
    info!("Protocol: {}", protocol.yellow());

    // Load or generate keypair
    let (keypair, is_staked) = if let Some(ref path) = keypair_path {
        info!("Loading keypair from: {:?}", path);
        let kp = load_keypair_from_file(path)?;
        info!("Successfully loaded keypair");
        info!("  ✓ Public key: {}", kp.pubkey().to_string().cyan());
        info!("  ✓ Base58: {}", kp.pubkey().to_string());
        (kp, true)
    } else {
        info!("Generating new ephemeral keypair (not staked)");
        let kp = Keypair::new();
        info!("  ⚠ Public key: {}", kp.pubkey().to_string().yellow());
        info!("  ⚠ Note: This random keypair won't have stake");
        (kp, false)
    };

    let (cert, key) = new_dummy_x509_certificate(&keypair);

    let client_config = create_client_config(cert, key, &protocol)?;

    let mut endpoint = Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);

    info!("{} Connecting to server...", "[CLIENT]".green().bold());

    let connection_id = format!("{}.sol", keypair.pubkey().to_string()[..8].to_string());
    let tracker = Arc::new(ConnectionTracker::new(connection_id.clone(), server_addr));

    log_timeout_config(
        Some(MAX_IDLE_TIMEOUT),
        Some(KEEP_ALIVE_INTERVAL),
        Some(DEFAULT_WAIT_FOR_CHUNK_TIMEOUT),
    );

    tracker.log_event(ConnectionEvent::HandshakeStarted {
        timestamp: chrono::Utc::now(),
    }).await;

    let handshake_start = Instant::now();

    let server_name = format!("{}", server_addr.ip());
    info!("{} Connecting to {} with SNI: {}", "[CLIENT]".green().bold(), server_addr, server_name);

    let connecting = endpoint.connect(server_addr, &server_name)?;
    info!("{} Connection attempt initiated, waiting for handshake...", "[CLIENT]".green().bold());

    let connection = match timeout(QUIC_CONNECTION_HANDSHAKE_TIMEOUT, connecting).await {
        Ok(Ok(conn)) => {
            let duration_ms = handshake_start.elapsed().as_millis() as u64;
            tracker.log_event(ConnectionEvent::HandshakeCompleted {
                timestamp: chrono::Utc::now(),
                duration_ms,
            }).await;

            tracker.log_event(ConnectionEvent::ConnectionEstablished {
                timestamp: chrono::Utc::now(),
                total_duration_ms: tracker.start_time.elapsed().as_millis() as u64,
            }).await;

            info!("{} Connection established! Handshake took {}ms", "[CLIENT]".green().bold(), duration_ms);

            let remote = conn.remote_address();
            info!("{} Remote address: {}", "[CLIENT]".green().bold(), remote);
            info!("{} Connection ID: {:?}", "[CLIENT]".green().bold(), conn.stable_id());

            info!("{} Connection parameters:", "[CLIENT]".green().bold());
            info!("  ✓ RTT: {:?}", conn.rtt());
            info!("  ✓ Stable ID: {:?}", conn.stable_id());

            let stats = conn.stats();
            info!("{} Connection statistics:", "[CLIENT]".green().bold());
            info!("  ✓ Path RTT: {:?}", stats.path.rtt);
            info!("  ✓ Congestion window: {} bytes", stats.path.cwnd);
            info!("  ✓ Packets sent: {}", stats.path.sent_packets);
            if stats.path.lost_packets > 0 {
                info!("  ⚠ Packets lost: {} ({} bytes)", stats.path.lost_packets, stats.path.lost_bytes);
            }

            conn
        }
        Ok(Err(e)) => {
            error!("{} Connection failed: {:?}", "[CLIENT]".red().bold(), e);

            tracker.log_event(ConnectionEvent::ConnectionError {
                error: format!("{:?}", e),
                timestamp: chrono::Utc::now(),
            }).await;
            return Err(e.into());
        }
        Err(_) => {
            error!("{} Handshake timeout after {:?}", "[CLIENT]".red().bold(), QUIC_CONNECTION_HANDSHAKE_TIMEOUT);
            tracker.log_event(ConnectionEvent::ConnectionError {
                error: "Handshake timeout".to_string(),
                timestamp: chrono::Utc::now(),
            }).await;
            return Err(anyhow::anyhow!("Handshake timeout"));
        }
    };

    // Monitor connection in background
    let tracker_clone = tracker.clone();
    let connection_clone = connection.clone();
    tokio::spawn(async move {
        monitor_connection(connection_clone, tracker_clone).await;
    });

    // Run test mode
    match mode.as_str() {
        "idle" | "precision" => {
            info!("{} Running precision idle mode - testing exact server timeout", "[MODE]".yellow().bold());
            test_idle_mode(connection, tracker.clone()).await?;
        }
        "continuous" | "continous" => { // Accept both spellings
            info!("{} Running continuous mode - sending data constantly", "[MODE]".yellow().bold());
            test_continuous_mode(connection, tracker.clone()).await?;
        }
        "burst" => {
            info!("{} Running burst mode - periodic data bursts", "[MODE]".yellow().bold());
            test_burst_mode(connection, tracker.clone()).await?;
        }
        "heartbeat" => {
            info!("{} Running heartbeat mode - periodic keep-alive", "[MODE]".yellow().bold());
            test_heartbeat_mode(connection, tracker.clone()).await?;
        }
        _ => {
            error!("Unknown mode: {}. Valid modes: idle/precision, continuous, burst, heartbeat", mode);
            return Err(anyhow::anyhow!("Unknown mode: {}. Valid modes: idle/precision, continuous, burst, heartbeat", mode));
        }
    }

    // Print summary
    tracker.print_summary().await;

    Ok(())
}

async fn run_server(listen_addr: SocketAddr, keypair_path: Option<PathBuf>) -> Result<()> {
    info!("{} Starting QUIC server", "[SERVER]".green().bold());
    info!("Listen address: {}", listen_addr.to_string().cyan());

    // Load or generate keypair
    let keypair = if let Some(path) = keypair_path {
        info!("Loading keypair from: {:?}", path);
        load_keypair_from_file(path)?
    } else {
        info!("Generating new keypair");
        Keypair::new()
    };
    info!("Server pubkey: {}", keypair.pubkey().to_string().cyan());

    // Create TLS certificate
    let (cert, key) = new_dummy_x509_certificate(&keypair);

    // Configure server
    let server_config = create_server_config(cert, key)?;

    // Create endpoint
    let socket = UdpSocket::bind(listen_addr)?;
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;

    info!("{} Server listening on {}", "[SERVER]".green().bold(), listen_addr);

    // Log timeout configuration
    log_timeout_config(
        Some(MAX_IDLE_TIMEOUT),
        Some(KEEP_ALIVE_INTERVAL),
        Some(DEFAULT_WAIT_FOR_CHUNK_TIMEOUT),
    );

    // Accept connections
    while let Some(connecting) = endpoint.accept().await {
        let remote = connecting.remote_address();
        info!("{} New connection from {}", "[SERVER]".green().bold(), remote.to_string().cyan());

        tokio::spawn(async move {
            if let Err(e) = handle_connection(connecting).await {
                error!("{} Connection handler error: {:?}", "[SERVER]".red().bold(), e);
            }
        });
    }

    Ok(())
}

async fn handle_connection(connecting: quinn::Incoming) -> Result<()> {
    let remote = connecting.remote_address();
    let connection_id = format!("server-conn-{}", remote);
    let tracker = Arc::new(ConnectionTracker::new(connection_id, remote));

    tracker.log_event(ConnectionEvent::HandshakeStarted {
        timestamp: chrono::Utc::now(),
    }).await;

    let handshake_start = Instant::now();
    let connection = match timeout(QUIC_CONNECTION_HANDSHAKE_TIMEOUT, connecting).await {
        Ok(Ok(conn)) => {
            let duration_ms = handshake_start.elapsed().as_millis() as u64;
            tracker.log_event(ConnectionEvent::HandshakeCompleted {
                timestamp: chrono::Utc::now(),
                duration_ms,
            }).await;

            tracker.log_event(ConnectionEvent::ConnectionEstablished {
                timestamp: chrono::Utc::now(),
                total_duration_ms: tracker.start_time.elapsed().as_millis() as u64,
            }).await;

            conn
        }
        Ok(Err(e)) => {
            tracker.log_event(ConnectionEvent::ConnectionError {
                error: format!("{:?}", e),
                timestamp: chrono::Utc::now(),
            }).await;
            return Err(e.into());
        }
        Err(_) => {
            tracker.log_event(ConnectionEvent::ConnectionError {
                error: "Handshake timeout".to_string(),
                timestamp: chrono::Utc::now(),
            }).await;
            return Err(anyhow::anyhow!("Handshake timeout"));
        }
    };

    // Monitor connection
    let tracker_clone = tracker.clone();
    let connection_clone = connection.clone();
    tokio::spawn(async move {
        monitor_connection(connection_clone, tracker_clone).await;
    });

    // Handle incoming streams
    loop {
        select! {
            stream = connection.accept_uni() => {
                match stream {
                    Ok(recv_stream) => {
                        let stream_id = tracker.stream_count.fetch_add(1, Ordering::SeqCst);
                        tracker.log_event(ConnectionEvent::StreamOpened {
                            stream_id,
                            timestamp: chrono::Utc::now(),
                        }).await;

                        let tracker_clone = tracker.clone();
                        tokio::spawn(async move {
                            handle_stream(recv_stream, stream_id, tracker_clone).await;
                        });
                    }
                    Err(e) => {
                        tracker.log_event(ConnectionEvent::ConnectionError {
                            error: format!("Stream accept error: {:?}", e),
                            timestamp: chrono::Utc::now(),
                        }).await;
                        break;
                    }
                }
            }
        }
    }

    tracker.print_summary().await;
    Ok(())
}

async fn handle_stream(mut stream: RecvStream, stream_id: u64, tracker: Arc<ConnectionTracker>) {
    let stream_start = Instant::now();
    let mut total_bytes = 0;

    loop {
        match timeout(DEFAULT_WAIT_FOR_CHUNK_TIMEOUT, stream.read_chunk(1024, true)).await {
            Ok(Ok(Some(chunk))) => {
                total_bytes += chunk.bytes.len();
                tracker.bytes_received.fetch_add(chunk.bytes.len() as u64, Ordering::SeqCst);

                tracker.log_event(ConnectionEvent::StreamDataReceived {
                    stream_id,
                    bytes: chunk.bytes.len(),
                    timestamp: chrono::Utc::now(),
                }).await;
            }
            Ok(Ok(None)) => {
                // Stream finished
                break;
            }
            Ok(Err(e)) => {
                tracker.log_event(ConnectionEvent::ConnectionError {
                    error: format!("Stream {} read error: {:?}", stream_id, e),
                    timestamp: chrono::Utc::now(),
                }).await;
                break;
            }
            Err(_) => {
                tracker.log_event(ConnectionEvent::StreamTimeout {
                    stream_id,
                    timestamp: chrono::Utc::now(),
                    timeout_duration_ms: DEFAULT_WAIT_FOR_CHUNK_TIMEOUT.as_millis() as u64,
                }).await;
                break;
            }
        }
    }

    let duration_ms = stream_start.elapsed().as_millis() as u64;
    tracker.log_event(ConnectionEvent::StreamClosed {
        stream_id,
        timestamp: chrono::Utc::now(),
        duration_ms,
    }).await;
}

async fn monitor_connection(connection: Connection, tracker: Arc<ConnectionTracker>) {
    let monitor_start = Instant::now();
    let result = connection.closed().await;
    let exact_close_time = monitor_start.elapsed();

    let total_duration_ms = tracker.start_time.elapsed().as_millis() as u64;

    // Log precise closure timing
    error!(
        "Connection closed after EXACTLY {:.3}s ({} ms) from establishment",
        exact_close_time.as_secs_f64(),
        exact_close_time.as_millis()
    );

    match &result {
        quinn::ConnectionError::ApplicationClosed(frame) => {
            let reason = decode_close_error_code(frame.error_code);
            error!("Application close code: {} - {}", frame.error_code.into_inner(), reason);
            tracker.log_event(ConnectionEvent::ConnectionClosed {
                reason: reason.clone(),
                error_code: Some(frame.error_code),
                timestamp: chrono::Utc::now(),
                total_connection_duration_ms: total_duration_ms,
            }).await;
        }
        quinn::ConnectionError::ConnectionClosed(frame) => {
            error!("Connection closed by peer: error_code={}, reason={}",
                frame.error_code,
                String::from_utf8_lossy(&frame.reason));
            let reason = format!("Peer closed: {}", String::from_utf8_lossy(&frame.reason));
            tracker.log_event(ConnectionEvent::ConnectionClosed {
                reason,
                error_code: None,
                timestamp: chrono::Utc::now(),
                total_connection_duration_ms: total_duration_ms,
            }).await;
        }
        quinn::ConnectionError::TimedOut => {
            error!("Connection timed out (idle timeout reached)");
            tracker.log_event(ConnectionEvent::ConnectionClosed {
                reason: "Idle timeout".to_string(),
                error_code: None,
                timestamp: chrono::Utc::now(),
                total_connection_duration_ms: total_duration_ms,
            }).await;
        }
        other => {
            let reason = decode_connection_error(other);
            error!("Connection closed: {}", reason);
            tracker.log_event(ConnectionEvent::ConnectionClosed {
                reason,
                error_code: None,
                timestamp: chrono::Utc::now(),
                total_connection_duration_ms: total_duration_ms,
            }).await;
        }
    }
}

// Test modes
async fn test_idle_mode(connection: Connection, tracker: Arc<ConnectionTracker>) -> Result<()> {
    info!("Testing precise server-side timeout detection");

    // Send initial data immediately to avoid 2-second stream timeout
    info!("Sending initial data packet to establish connection...");
    let connection_established_time = Instant::now();

    // match connection.open_uni().await {
    //     Ok(mut stream) => {
    //         let data = b"INITIAL_DATA_PING_PING_PING_PING_PING_PING_PING";
    //         match stream.write_all(data).await {
    //             Ok(_) => {
    //                 stream.finish().ok(); // Close stream properly
    //                 info!("Initial data sent successfully - connection now established");
    //                 tracker.bytes_sent.fetch_add(data.len() as u64, Ordering::SeqCst);
    //             }
    //             Err(e) => {
    //                 error!("Failed to send initial data: {:?}", e);
    //             }
    //         }
    //     }
    //     Err(e) => {
    //         error!("Failed to open initial stream: {:?}", e);
    //         return Err(e.into());
    //     }
    // }

    // Now wait and monitor EXACTLY when the connection expires
    info!("\n{}", "=".repeat(80).bright_yellow());
    info!("{}", "PRECISE TIMEOUT DETECTION MODE".bright_yellow().bold());
    info!("Monitoring server-side connection timeout without any client interference...");
    info!("Connection established at: {:?}", connection_established_time);
    info!("{}", "=".repeat(80).bright_yellow());

    let mut last_second = 0u64;
    let mut last_5s_mark = 0u64;

    // Use a tight loop for precise timing
    loop {
        let elapsed = connection_established_time.elapsed();
        let elapsed_secs = elapsed.as_secs();
        let elapsed_ms = elapsed.as_millis();

        // Log every second for precision
        if elapsed_secs > last_second {
            last_second = elapsed_secs;
            info!(
                "[{:>6.3}s] Connection still ALIVE",
                elapsed.as_secs_f64()
            );
        }

        // More detailed log every 5 seconds
        if elapsed_secs >= last_5s_mark + 5 {
            last_5s_mark = elapsed_secs;
            info!(
                "[{:>6.3}s] Detailed status - RTT: {:?}, stable_id: {:?}",
                elapsed.as_secs_f64(),
                connection.rtt(),
                connection.stable_id()
            );
        }

        // Check if connection closed with high precision
        if let Some(reason) = connection.close_reason() {
            let final_elapsed = connection_established_time.elapsed();

            // Log with millisecond precision
            error!(
                "\n{}\nCONNECTION CLOSED!\nExact time: {:.3}s ({} ms)\nReason: {:?}\n{}",
                "=".repeat(80),
                final_elapsed.as_secs_f64(),
                final_elapsed.as_millis(),
                reason,
                "=".repeat(80)
            );

            // Decode the close reason if it's an application close
            match &reason {
                quinn::ConnectionError::ApplicationClosed(frame) => {
                    let decoded = decode_close_error_code(frame.error_code);
                    error!("Decoded close reason: {}", decoded);
                }
                quinn::ConnectionError::ConnectionClosed(frame) => {
                    error!("Peer closed connection: {}", String::from_utf8_lossy(&frame.reason));
                }
                _ => {}
            }

            break;
        }

        // Use shorter sleep for more precise detection
        sleep(Duration::from_millis(50)).await;
    }

    // Final analysis
    let total_lifetime = connection_established_time.elapsed();
    println!("\n{}", "=".repeat(80).bright_cyan());
    println!("{}", "SERVER-SIDE TIMEOUT ANALYSIS".bright_cyan().bold());
    println!("Connection lifetime: {:.3}s", total_lifetime.as_secs_f64());
    println!("Connection lifetime (ms): {}", total_lifetime.as_millis());

    // Analyze what timeout this likely represents
    let lifetime_secs = total_lifetime.as_secs();
    if lifetime_secs >= 8 && lifetime_secs <= 12 {
        println!("⚠️ This appears to be a 10-second idle timeout");
    } else if lifetime_secs >= 28 && lifetime_secs <= 32 {
        println!("⚠️ This appears to be a 30-second idle timeout");
    } else if lifetime_secs >= 58 && lifetime_secs <= 62 {
        println!("⚠️ This appears to be a 60-second idle timeout");
    } else if lifetime_secs <= 2 {
        println!("⚠️ This appears to be a stream-level timeout or immediate rejection");
    } else {
        println!("⚠️ Unusual timeout duration - may be custom configuration");
    }
    println!("{}", "=".repeat(80).bright_cyan());

    Ok(())
}

async fn test_continuous_mode(connection: Connection, tracker: Arc<ConnectionTracker>) -> Result<()> {
    info!("Testing connection keep-alive with small ping packets");

    // Ask user for ping interval
    println!("\n{}", "="
        .repeat(80)
        .bright_yellow());
    println!("{}", "Keep-Alive Test Configuration:".bright_yellow().bold());
    println!("Enter ping interval in seconds (e.g., 0.5 for 500ms, 1 for 1s, 0 to disable):");
    println!("Default is 0.5 seconds if you just press Enter");
    println!("{}", "="
        .repeat(80)
        .bright_yellow());

    let mut input = String::new();
    std::io::stdin().read_line(&mut input).ok();
    let ping_interval_secs: f64 = input.trim().parse().unwrap_or(0.5);

    let start_time = Instant::now();
    let mut last_log = Instant::now();
    let mut ping_count = 0u64;
    let mut last_ping = Instant::now();

    if ping_interval_secs > 0.0 {
        info!(
            "Will send ping packets every {:.1} seconds to keep connection alive",
            ping_interval_secs
        );

        let ping_interval = Duration::from_millis((ping_interval_secs * 1000.0) as u64);

        loop {
            // Send ping if interval elapsed
            if last_ping.elapsed() >= ping_interval {
                ping_count += 1;

                // Try to send a small packet on a new stream
                match connection.open_uni().await {
                    Ok(mut stream) => {
                        let ping_data = format!("PING:{}", ping_count);

                        // CRITICAL: Send data IMMEDIATELY after opening stream to avoid 2-second timeout
                        match stream.write_all(ping_data.as_bytes()).await {
                            Ok(_) => {
                                // Close the stream cleanly and immediately
                                match stream.finish() {
                                    Ok(_) => {
                                        let elapsed = start_time.elapsed();
                                        info!(
                                            "[{:>7.1}s] Ping #{} sent successfully",
                                            elapsed.as_secs_f64(),
                                            ping_count
                                        );

                                        tracker.bytes_sent.fetch_add(ping_data.len() as u64, Ordering::SeqCst);
                                        tracker.log_event(ConnectionEvent::HeartbeatSent {
                                            sequence: ping_count,
                                            timestamp: chrono::Utc::now(),
                                        }).await;
                                    }
                                    Err(e) => {
                                        let elapsed = start_time.elapsed();
                                        error!(
                                            "[{:>7.1}s] Failed to finish stream for ping #{}: {:?}",
                                            elapsed.as_secs_f64(),
                                            ping_count,
                                            e
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                let elapsed = start_time.elapsed();
                                error!(
                                    "[{:>7.1}s] Failed to send ping #{}: {:?}",
                                    elapsed.as_secs_f64(),
                                    ping_count,
                                    e
                                );

                                // Check if connection is closing
                                if let Some(reason) = connection.close_reason() {
                                    error!(
                                        "Connection closed after {:.1}s and {} pings - Reason: {:?}",
                                        elapsed.as_secs_f64(),
                                        ping_count - 1,
                                        reason
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let elapsed = start_time.elapsed();
                        error!(
                            "[{:>7.1}s] Failed to open stream for ping #{}: {:?}",
                            elapsed.as_secs_f64(),
                            ping_count,
                            e
                        );

                        // Connection might be closing
                        if let Some(reason) = connection.close_reason() {
                            error!(
                                "Connection closed after {:.1}s and {} pings - Reason: {:?}",
                                elapsed.as_secs_f64(),
                                ping_count - 1,
                                reason
                            );
                            break;
                        }
                    }
                }

                last_ping = Instant::now();
            }

            // Periodic status log
            if last_log.elapsed() >= Duration::from_secs(10) {
                let elapsed = start_time.elapsed();
                info!(
                    "STATUS: Connection alive for {:.1}s - Sent {} pings",
                    elapsed.as_secs_f64(),
                    ping_count
                );
                last_log = Instant::now();
            }

            // Check if connection closed
            if let Some(reason) = connection.close_reason() {
                let elapsed = start_time.elapsed();
                error!(
                    "Connection closed after {:.1}s and {} pings - Reason: {:?}",
                    elapsed.as_secs_f64(),
                    ping_count,
                    reason
                );
                break;
            }

            // Small sleep to avoid busy loop
            sleep(Duration::from_millis(10)).await;
        }
    } else {
        // No pings - just wait and observe natural timeout
        info!("Ping disabled - waiting to observe natural connection timeout...");

        loop {
            if last_log.elapsed() >= Duration::from_secs(5) {
                let elapsed = start_time.elapsed();
                info!(
                    "Connection still alive after {:.1}s - no data sent",
                    elapsed.as_secs_f64()
                );
                last_log = Instant::now();
            }

            if let Some(reason) = connection.close_reason() {
                let elapsed = start_time.elapsed();
                error!(
                    "Connection closed after {:.1}s - Reason: {:?}",
                    elapsed.as_secs_f64(),
                    reason
                );
                break;
            }

            sleep(Duration::from_millis(100)).await;
        }
    }

    // Print analysis
    let total_time = start_time.elapsed();
    println!("\n{}", "="
        .repeat(80)
        .bright_cyan());
    println!("{}", "Connection Lifetime Analysis:".bright_cyan().bold());
    println!("  Total connection duration: {:.1}s", total_time.as_secs_f64());
    println!("  Total pings sent: {}", ping_count);
    if ping_count > 0 && ping_interval_secs > 0.0 {
        println!("  Ping interval: {:.1}s", ping_interval_secs);
        println!("  Average ping success rate: {:.1}%",
            (ping_count as f64 / (total_time.as_secs_f64() / ping_interval_secs) * 100.0));
    }
    println!("{}", "="
        .repeat(80)
        .bright_cyan());

    Ok(())
}

async fn test_burst_mode(connection: Connection, tracker: Arc<ConnectionTracker>) -> Result<()> {
    info!("Sending data in bursts with idle periods");

    let mut burst_count = 0;
    loop {
        // Send burst
        info!("Sending burst {}", burst_count);
        let mut stream = connection.open_uni().await?;
        let stream_id = tracker.stream_count.fetch_add(1, Ordering::SeqCst);

        tracker.log_event(ConnectionEvent::StreamOpened {
            stream_id,
            timestamp: chrono::Utc::now(),
        }).await;

        for i in 0..10 {
            let data = format!("Burst {} packet {}", burst_count, i);
            let bytes = data.as_bytes();
            stream.write_all(bytes).await?;

            tracker.bytes_sent.fetch_add(bytes.len() as u64, Ordering::SeqCst);
            tracker.log_event(ConnectionEvent::StreamDataSent {
                stream_id,
                bytes: bytes.len(),
                timestamp: chrono::Utc::now(),
            }).await;
        }

        stream.finish()?;

        // Idle period
        info!("Idle for 2 seconds...");
        sleep(Duration::from_secs(2)).await;

        burst_count += 1;

        if connection.close_reason().is_some() {
            break;
        }
    }

    Ok(())
}

async fn test_heartbeat_mode(connection: Connection, tracker: Arc<ConnectionTracker>) -> Result<()> {
    info!("Sending heartbeat packets every 500ms to keep connection alive");

    let mut heartbeat_interval = interval(Duration::from_millis(500));
    let start_time = Instant::now();
    let mut success_count = 0u64;
    let mut fail_count = 0u64;

    loop {
        heartbeat_interval.tick().await;

        let seq = tracker.heartbeat_seq.fetch_add(1, Ordering::SeqCst);
        let heartbeat_data = format!("HEARTBEAT:{}", seq);

        match connection.open_uni().await {
            Ok(mut stream) => {
                let stream_id = tracker.stream_count.fetch_add(1, Ordering::SeqCst);

                // CRITICAL: Send data immediately to avoid 2-second timeout
                match stream.write_all(heartbeat_data.as_bytes()).await {
                    Ok(_) => {
                        match stream.finish() {
                            Ok(_) => {
                                success_count += 1;
                                tracker.bytes_sent.fetch_add(heartbeat_data.len() as u64, Ordering::SeqCst);
                                tracker.log_event(ConnectionEvent::HeartbeatSent {
                                    sequence: seq,
                                    timestamp: chrono::Utc::now(),
                                }).await;

                                // Log status every 10 heartbeats
                                if success_count % 10 == 0 {
                                    let elapsed = start_time.elapsed();
                                    info!(
                                        "[{:>7.1}s] Sent {} heartbeats successfully (failed: {})",
                                        elapsed.as_secs_f64(),
                                        success_count,
                                        fail_count
                                    );
                                }
                            }
                            Err(e) => {
                                fail_count += 1;
                                error!("Failed to finish heartbeat stream: {:?}", e);
                            }
                        }
                    }
                    Err(e) => {
                        fail_count += 1;
                        error!("Heartbeat write error: {:?}", e);

                        // Check if connection is closing
                        if connection.close_reason().is_some() {
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                fail_count += 1;
                let elapsed = start_time.elapsed();
                error!(
                    "[{:>7.1}s] Failed to open heartbeat stream: {:?}",
                    elapsed.as_secs_f64(),
                    e
                );

                // Connection is likely closing
                if let Some(reason) = connection.close_reason() {
                    info!(
                        "Connection closed after {:.1}s and {} heartbeats - Reason: {:?}",
                        elapsed.as_secs_f64(),
                        success_count,
                        reason
                    );
                    break;
                }
            }
        }
    }

    // Print final summary
    let elapsed = start_time.elapsed();
    println!("\n{}", "="
        .repeat(80)
        .bright_cyan());
    println!("{}", "Heartbeat Mode Summary:".bright_cyan().bold());
    println!("  Connection duration: {:.1}s", elapsed.as_secs_f64());
    println!("  Successful heartbeats: {}", success_count);
    println!("  Failed heartbeats: {}", fail_count);
    if success_count > 0 {
        println!("  Success rate: {:.1}%", (success_count as f64 / (success_count + fail_count) as f64) * 100.0);
    }
    println!("{}", "="
        .repeat(80)
        .bright_cyan());

    Ok(())
}

fn create_client_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>, protocol: &str) -> Result<ClientConfig> {
    // Create crypto provider with only X25519 (like Solana)
    let mut crypto_provider = rustls::crypto::ring::default_provider();
    crypto_provider.kx_groups.retain(|kx| kx.name() == rustls::NamedGroup::X25519);

    let mut crypto_config = rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_client_auth_cert(vec![cert], key)?;

    // Set ALPN protocols based on requested protocol
    let alpn_protocols = match protocol {
        "tpu" => vec![ALPN_TPU_PROTOCOL.to_vec()],
        "turbine" => vec![ALPN_TURBINE_PROTOCOL.to_vec()],
        "auto" => {
            // For auto mode, try both protocols
            info!("Using auto mode - will try: solana-tpu, solana-turbine");
            vec![
                ALPN_TPU_PROTOCOL.to_vec(),
                ALPN_TURBINE_PROTOCOL.to_vec(),
            ]
        }
        _ => vec![ALPN_TPU_PROTOCOL.to_vec()],
    };

    crypto_config.alpn_protocols = alpn_protocols;
    crypto_config.enable_early_data = true;

    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(crypto_config)?;
    let mut config = ClientConfig::new(Arc::new(quic_config));

    config.transport_config(Arc::new(create_transport_config()));

    Ok(config)
}

fn create_server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Result<ServerConfig> {
    // Create crypto provider with only X25519 (like Solana)
    let mut crypto_provider = rustls::crypto::ring::default_provider();
    crypto_provider.kx_groups.retain(|kx| kx.name() == rustls::NamedGroup::X25519);

    let mut crypto_config = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;

    // Server supports both protocols
    crypto_config.alpn_protocols = vec![
        ALPN_TPU_PROTOCOL.to_vec(),
        ALPN_TURBINE_PROTOCOL.to_vec(),
    ];

    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(crypto_config)?;
    let mut config = ServerConfig::with_crypto(Arc::new(quic_config));

    config
        .transport_config(Arc::new(create_transport_config()))
        .migration(false);

    Ok(config)
}

fn create_transport_config() -> TransportConfig {
    let mut config = TransportConfig::default();

    config
        .keep_alive_interval(Some(KEEP_ALIVE_INTERVAL))
        .max_idle_timeout(Some(IdleTimeout::try_from(MAX_IDLE_TIMEOUT).unwrap()))
        .max_concurrent_bidi_streams(VarInt::from(0u8))
        .max_concurrent_uni_streams(VarInt::from(128u32))
        .datagram_receive_buffer_size(Some(256 * 1024 * 1024))
        .datagram_send_buffer_size(128 * 1024 * 1024)
        .initial_mtu(1280)
        .min_mtu(1280);

    config
}

// Skip server certificate verification for testing
#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Log certificate details for debugging
        info!("Server certificate verification:");
        info!("  Server name: {:?}", server_name);
        info!("  Certificate size: {} bytes", end_entity.len());

        // Always accept for debugging purposes
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}
