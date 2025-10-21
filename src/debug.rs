//! Debug utilities for tracking QUIC connection lifecycle

use chrono::{DateTime, Utc};
use colored::*;
use log::info;
use quinn::{ConnectionError, VarInt};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Connection lifecycle events
#[derive(Debug, Clone)]
pub enum ConnectionEvent {
    // Connection establishment
    ConnectionInitiated {
        remote: std::net::SocketAddr,
        timestamp: DateTime<Utc>,
    },
    HandshakeStarted {
        timestamp: DateTime<Utc>,
    },
    HandshakeCompleted {
        timestamp: DateTime<Utc>,
        duration_ms: u64,
    },
    ConnectionEstablished {
        timestamp: DateTime<Utc>,
        total_duration_ms: u64,
    },

    // Stream events
    StreamOpened {
        stream_id: u64,
        timestamp: DateTime<Utc>,
    },
    StreamDataSent {
        stream_id: u64,
        bytes: usize,
        timestamp: DateTime<Utc>,
    },
    StreamDataReceived {
        stream_id: u64,
        bytes: usize,
        timestamp: DateTime<Utc>,
    },
    StreamClosed {
        stream_id: u64,
        timestamp: DateTime<Utc>,
        duration_ms: u64,
    },

    // Timeout events
    IdleTimeout {
        timestamp: DateTime<Utc>,
        idle_duration_ms: u64,
    },
    StreamTimeout {
        stream_id: u64,
        timestamp: DateTime<Utc>,
        timeout_duration_ms: u64,
    },

    // Connection closure
    ConnectionClosing {
        reason: String,
        error_code: Option<VarInt>,
        timestamp: DateTime<Utc>,
    },
    ConnectionClosed {
        reason: String,
        error_code: Option<VarInt>,
        timestamp: DateTime<Utc>,
        total_connection_duration_ms: u64,
    },

    // Error events
    ConnectionError {
        error: String,
        timestamp: DateTime<Utc>,
    },

    // Keep-alive/heartbeat
    HeartbeatSent {
        sequence: u64,
        timestamp: DateTime<Utc>,
    },
    HeartbeatReceived {
        sequence: u64,
        rtt_ms: u64,
        timestamp: DateTime<Utc>,
    },
    HeartbeatTimeout {
        sequence: u64,
        timestamp: DateTime<Utc>,
    },
}

/// Connection tracker for debugging
pub struct ConnectionTracker {
    pub connection_id: String,
    pub remote_addr: std::net::SocketAddr,
    pub events: Arc<RwLock<Vec<ConnectionEvent>>>,
    pub start_time: Instant,
    pub handshake_start: Option<Instant>,
    pub established_time: Option<Instant>,
    pub last_activity: Arc<RwLock<Instant>>,
    pub stream_count: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_received: AtomicU64,
    pub heartbeat_seq: AtomicU64,
}

impl ConnectionTracker {
    pub fn new(connection_id: String, remote_addr: std::net::SocketAddr) -> Self {
        info!(
            "{} {} New connection tracker for {}",
            "[TRACKER]".green().bold(),
            connection_id.yellow(),
            remote_addr.to_string().cyan()
        );

        let tracker = Self {
            connection_id: connection_id.clone(),
            remote_addr,
            events: Arc::new(RwLock::new(Vec::new())),
            start_time: Instant::now(),
            handshake_start: None,
            established_time: None,
            last_activity: Arc::new(RwLock::new(Instant::now())),
            stream_count: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            heartbeat_seq: AtomicU64::new(0),
        };

        // Log initial event
        let event = ConnectionEvent::ConnectionInitiated {
            remote: remote_addr,
            timestamp: Utc::now(),
        };

        let events = tracker.events.clone();
        tokio::spawn(async move {
            events.write().await.push(event);
        });

        tracker
    }

    pub async fn log_event(&self, event: ConnectionEvent) {
        let elapsed = self.start_time.elapsed();
        let event_name = match &event {
            ConnectionEvent::ConnectionInitiated { .. } => "CONNECTION_INITIATED",
            ConnectionEvent::HandshakeStarted { .. } => "HANDSHAKE_STARTED",
            ConnectionEvent::HandshakeCompleted { .. } => "HANDSHAKE_COMPLETED",
            ConnectionEvent::ConnectionEstablished { .. } => "CONNECTION_ESTABLISHED",
            ConnectionEvent::StreamOpened { .. } => "STREAM_OPENED",
            ConnectionEvent::StreamDataSent { .. } => "STREAM_DATA_SENT",
            ConnectionEvent::StreamDataReceived { .. } => "STREAM_DATA_RECEIVED",
            ConnectionEvent::StreamClosed { .. } => "STREAM_CLOSED",
            ConnectionEvent::IdleTimeout { .. } => "IDLE_TIMEOUT",
            ConnectionEvent::StreamTimeout { .. } => "STREAM_TIMEOUT",
            ConnectionEvent::ConnectionClosing { .. } => "CONNECTION_CLOSING",
            ConnectionEvent::ConnectionClosed { .. } => "CONNECTION_CLOSED",
            ConnectionEvent::ConnectionError { .. } => "CONNECTION_ERROR",
            ConnectionEvent::HeartbeatSent { .. } => "HEARTBEAT_SENT",
            ConnectionEvent::HeartbeatReceived { .. } => "HEARTBEAT_RECEIVED",
            ConnectionEvent::HeartbeatTimeout { .. } => "HEARTBEAT_TIMEOUT",
        };

        // Color code based on event type
        let colored_event = match &event {
            ConnectionEvent::ConnectionEstablished { .. } => event_name.green().bold(),
            ConnectionEvent::ConnectionError { .. } |
            ConnectionEvent::ConnectionClosing { .. } |
            ConnectionEvent::ConnectionClosed { .. } => event_name.red().bold(),
            ConnectionEvent::IdleTimeout { .. } |
            ConnectionEvent::StreamTimeout { .. } |
            ConnectionEvent::HeartbeatTimeout { .. } => event_name.yellow().bold(),
            ConnectionEvent::HeartbeatSent { .. } |
            ConnectionEvent::HeartbeatReceived { .. } => event_name.blue(),
            _ => event_name.white(),
        };

        info!(
            "{} {} [+{:>8.3}s] {} - {:?}",
            "[EVENT]".cyan().bold(),
            self.connection_id.yellow(),
            elapsed.as_secs_f64(),
            colored_event,
            event
        );

        self.events.write().await.push(event);
        *self.last_activity.write().await = Instant::now();
    }

    pub async fn print_summary(&self) {
        let events = self.events.read().await;
        let duration = self.start_time.elapsed();

        println!("\n{}", "="
            .repeat(80)
            .bright_yellow());
        println!("{}", format!("CONNECTION SUMMARY - {}", self.connection_id).bright_yellow().bold());
        println!("{}", "="
            .repeat(80)
            .bright_yellow());

        println!("Remote Address: {}", self.remote_addr.to_string().cyan());
        println!("Total Duration: {:.3}s", duration.as_secs_f64());
        println!("Total Events: {}", events.len());
        println!("Streams Created: {}", self.stream_count.load(Ordering::Relaxed));
        println!("Bytes Sent: {}", self.bytes_sent.load(Ordering::Relaxed));
        println!("Bytes Received: {}", self.bytes_received.load(Ordering::Relaxed));

        // Count event types
        let mut event_counts: HashMap<&str, usize> = HashMap::new();
        for event in events.iter() {
            let event_type = match event {
                ConnectionEvent::ConnectionInitiated { .. } => "Initiated",
                ConnectionEvent::HandshakeStarted { .. } => "Handshake Started",
                ConnectionEvent::HandshakeCompleted { .. } => "Handshake Completed",
                ConnectionEvent::ConnectionEstablished { .. } => "Established",
                ConnectionEvent::StreamOpened { .. } => "Streams Opened",
                ConnectionEvent::StreamDataSent { .. } => "Data Sent",
                ConnectionEvent::StreamDataReceived { .. } => "Data Received",
                ConnectionEvent::StreamClosed { .. } => "Streams Closed",
                ConnectionEvent::IdleTimeout { .. } => "Idle Timeouts",
                ConnectionEvent::StreamTimeout { .. } => "Stream Timeouts",
                ConnectionEvent::ConnectionClosing { .. } => "Closing",
                ConnectionEvent::ConnectionClosed { .. } => "Closed",
                ConnectionEvent::ConnectionError { .. } => "Errors",
                ConnectionEvent::HeartbeatSent { .. } => "Heartbeats Sent",
                ConnectionEvent::HeartbeatReceived { .. } => "Heartbeats Received",
                ConnectionEvent::HeartbeatTimeout { .. } => "Heartbeat Timeouts",
            };
            *event_counts.entry(event_type).or_insert(0) += 1;
        }

        println!("\n{}", "Event Counts:".bright_cyan().bold());
        for (event_type, count) in event_counts.iter() {
            println!("  {} {}: {}", "→".cyan(), event_type, count);
        }

        // Find connection close reason
        for event in events.iter().rev() {
            if let ConnectionEvent::ConnectionClosed { reason, error_code, total_connection_duration_ms, .. } = event {
                println!("\n{}", "Connection Close Details:".bright_red().bold());
                println!("  Reason: {}", reason.red());
                if let Some(code) = error_code {
                    println!("  Error Code: {}", format!("{:?}", code).red());
                }
                println!("  Duration: {}ms", total_connection_duration_ms);
                break;
            }
        }

        println!("{}", "="
            .repeat(80)
            .bright_yellow());
    }
}

/// Decode connection close error codes (matching Solana's codes)
pub fn decode_close_error_code(code: VarInt) -> String {
    match code.into_inner() {
        1 => "DROPPED_ENTRY - Connection entry was dropped".to_string(),
        2 => {
            "".to_string()
        }
        3 => "EXCEED_MAX_STREAM_COUNT - Too many streams".to_string(),
        4 => "TOO_MANY - Too many connections".to_string(),
        5 => "INVALID_STREAM - Invalid stream data".to_string(),
        x => format!("Unknown error code: {}", x),
    }
}

/// Decode Quinn connection errors
pub fn decode_connection_error(error: &ConnectionError) -> String {
    match error {
        ConnectionError::TimedOut => "Connection timed out (no activity)".to_string(),
        ConnectionError::ConnectionClosed(frame) => {
            format!("Connection closed by peer: {:?}", frame)
        }
        ConnectionError::ApplicationClosed(frame) => {
            format!("Application closed connection: code={}, reason={}",
                frame.error_code,
                String::from_utf8_lossy(&frame.reason))
        }
        ConnectionError::TransportError(error) => {
            format!("Transport error: {:?}", error)
        }
        ConnectionError::Reset => "Connection reset by peer".to_string(),
        ConnectionError::LocallyClosed => "Connection closed locally".to_string(),
        ConnectionError::VersionMismatch => "QUIC version mismatch".to_string(),
        ConnectionError::CidsExhausted => "Connection IDs exhausted".to_string(),
    }
}

/// Log timeout configuration for debugging
pub fn log_timeout_config(
    idle_timeout: Option<Duration>,
    keep_alive: Option<Duration>,
    stream_timeout: Option<Duration>,
) {
    println!("\n{}", "TIMEOUT CONFIGURATION:".bright_magenta().bold());
    println!("  {} Idle Timeout: {:?}", "→".magenta(), idle_timeout);
    println!("  {} Keep-Alive Interval: {:?}", "→".magenta(), keep_alive);
    println!("  {} Stream Timeout: {:?}", "→".magenta(), stream_timeout);
    println!();
}