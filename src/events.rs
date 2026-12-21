use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

/// Severity level for flight-recorder events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum EventSeverity {
    Info,
    Allow,
    Scrub,
    Alert,
    Kill,
}

/// Specific telemetry event emitted by VeilCage during a sandboxed run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    SessionStarted {
        command: String,
        proxy_addr: String,
        secret_count: usize,
    },
    SecretInjected {
        secret_name: String,
        host: String,
        method: String,
        path: String,
        location: String,
    },
    ResponseScrubbed {
        secret_name: String,
        host: String,
        occurrences: usize,
    },
    SigV4Resigned {
        service: String,
        region: String,
        host: String,
        method: String,
        path: String,
    },
    EnvCloaked {
        path: String,
        cloaked_count: usize,
    },
    WorkspaceRolledBack {
        restored_files: usize,
        removed_rogue_files: usize,
        details: Vec<String>,
    },
    McpThreatDetected {
        tool_name: String,
        reason: String,
        blocked: bool,
    },
    DbAuthSwapped {
        engine: String,
        upstream_host: String,
        auth_mechanism: String,
    },
    DbQueryBlocked {
        engine: String,
        statement: String,
        reason: String,
    },
    RequestPassed {
        host: String,
        method: String,
        path: String,
        status: Option<u16>,
    },
    ExfiltrationBlocked {
        secret_name: String,
        target_host: String,
        method: String,
        path: String,
        encoding: String,
        location: String,
        snippet: String,
    },
    KillSwitchTriggered {
        reason: String,
        secret_name: String,
        target_host: String,
        encoding: String,
        latency_us: u64,
    },
    ChildExited {
        exit_code: Option<i32>,
        killed_by_veilcage: bool,
    },
    ProxyError {
        host: String,
        message: String,
    },
}

/// Timestamped forensic flight-recorder event.
/// INVARIANT: Real secret values must NEVER appear anywhere in an Event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightEvent {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub severity: EventSeverity,
    pub kind: EventKind,
}

impl FlightEvent {
    pub fn summary(&self) -> String {
        match &self.kind {
            EventKind::SessionStarted {
                command,
                proxy_addr,
                secret_count,
            } => format!(
                "Sandbox started: `{command}` | proxy {proxy_addr} | {secret_count} shadow secret(s) armed"
            ),
            EventKind::SecretInjected {
                secret_name,
                host,
                method,
                path,
                location,
            } => format!(
                "SWAP {secret_name} -> {host} ({method} {path}) [{location}]"
            ),
            EventKind::ResponseScrubbed {
                secret_name,
                host,
                occurrences,
            } => format!(
                "SCRUB {secret_name} echoed from {host} ({occurrences}x masked back to shadow)"
            ),
            EventKind::SigV4Resigned {
                service,
                region,
                host,
                method,
                path,
            } => format!(
                "SIGV4 RE-SIGN ({service}/{region}) -> {host} ({method} {path}) [HMAC-SHA256]"
            ),
            EventKind::EnvCloaked {
                path,
                cloaked_count,
            } => format!(
                "CLOAK {path} replaced on disk with {cloaked_count} shadow token(s)"
            ),
            EventKind::WorkspaceRolledBack {
                restored_files,
                removed_rogue_files,
                ..
            } => format!(
                "ROLLBACK workspace healed: {restored_files} file(s) restored, {removed_rogue_files} rogue file(s) deleted"
            ),
            EventKind::McpThreatDetected {
                tool_name,
                reason,
                blocked,
            } => {
                let verb = if *blocked { "STRIPPED" } else { "FLAGGED" };
                format!("MCP {verb} poisoned tool `{tool_name}`: {reason}")
            }
            EventKind::DbAuthSwapped {
                engine,
                upstream_host,
                auth_mechanism,
            } => format!(
                "DB AUTH SWAP ({engine}/{auth_mechanism}) -> {upstream_host} [real password isolated]"
            ),
            EventKind::DbQueryBlocked {
                engine,
                statement,
                reason,
            } => format!(
                "DB BLOCKED ({engine})! `{statement}` — {reason}"
            ),
            EventKind::RequestPassed {
                host,
                method,
                path,
                status,
            } => match status {
                Some(code) => format!("PASS {method} https://{host}{path} -> {code}"),
                None => format!("PASS {method} https://{host}{path}"),
            },
            EventKind::ExfiltrationBlocked {
                secret_name,
                target_host,
                encoding,
                location,
                ..
            } => format!(
                "BLOCKED EXFIL! {secret_name} via {encoding} in {location} -> {target_host} (UNAUTHORIZED)"
            ),
            EventKind::KillSwitchTriggered {
                secret_name,
                target_host,
                encoding,
                latency_us,
                ..
            } => format!(
                "KILL-SWITCH FIRED in {latency_us}us! {secret_name} ({encoding}) -> {target_host}"
            ),
            EventKind::ChildExited {
                exit_code,
                killed_by_veilcage,
            } => {
                if *killed_by_veilcage {
                    "Child process tree TERMINATED by VeilCage kill-switch".to_string()
                } else {
                    format!("Child exited cleanly (code: {:?})", exit_code)
                }
            }
            EventKind::ProxyError { host, message } => {
                format!("Proxy error ({host}): {message}")
            }
        }
    }
}

/// Live atomic metrics for TUI and summary reporting.
#[derive(Debug, Default)]
pub struct TelemetryCounters {
    pub swaps: AtomicU64,
    pub scrubs: AtomicU64,
    pub passed: AtomicU64,
    pub blocked_exfils: AtomicU64,
    pub kills: AtomicU64,
}

/// Snapshot of counters for rendering.
#[derive(Debug, Clone, Copy, Default)]
pub struct TelemetrySnapshot {
    pub swaps: u64,
    pub scrubs: u64,
    pub passed: u64,
    pub blocked_exfils: u64,
    pub kills: u64,
}

/// Signal sent when the kill-switch should immediately terminate the sandboxed process tree.
#[derive(Debug, Clone)]
pub struct KillSignal {
    pub secret_name: String,
    pub target_host: String,
    pub encoding: String,
    pub reason: String,
}

/// Shared flight-recorder event bus.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<FlightEvent>,
    kill_tx: broadcast::Sender<KillSignal>,
    seq: Arc<AtomicU64>,
    counters: Arc<TelemetryCounters>,
    history: Arc<Mutex<Vec<FlightEvent>>>,
    audit_path: Option<PathBuf>,
}

impl EventBus {
    pub fn new(audit_path: Option<PathBuf>) -> Self {
        let (tx, _) = broadcast::channel(512);
        let (kill_tx, _) = broadcast::channel(16);
        Self {
            tx,
            kill_tx,
            seq: Arc::new(AtomicU64::new(1)),
            counters: Arc::new(TelemetryCounters::default()),
            history: Arc::new(Mutex::new(Vec::with_capacity(256))),
            audit_path,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<FlightEvent> {
        self.tx.subscribe()
    }

    pub fn subscribe_kill(&self) -> broadcast::Receiver<KillSignal> {
        self.kill_tx.subscribe()
    }

    pub fn emit(&self, severity: EventSeverity, kind: EventKind) -> FlightEvent {
        match &kind {
            EventKind::SecretInjected { .. }
            | EventKind::SigV4Resigned { .. }
            | EventKind::DbAuthSwapped { .. } => {
                self.counters.swaps.fetch_add(1, Ordering::Relaxed);
            }
            EventKind::ResponseScrubbed { .. } => {
                self.counters.scrubs.fetch_add(1, Ordering::Relaxed);
            }
            EventKind::RequestPassed { .. } => {
                self.counters.passed.fetch_add(1, Ordering::Relaxed);
            }
            EventKind::ExfiltrationBlocked { .. }
            | EventKind::McpThreatDetected { .. }
            | EventKind::DbQueryBlocked { .. } => {
                self.counters.blocked_exfils.fetch_add(1, Ordering::Relaxed);
            }
            EventKind::KillSwitchTriggered { .. } => {
                self.counters.kills.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }

        let event = FlightEvent {
            id: self.seq.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now(),
            severity,
            kind,
        };

        if let Ok(mut hist) = self.history.lock() {
            if hist.len() >= 1000 {
                hist.remove(0);
            }
            hist.push(event.clone());
        }

        if let Some(ref path) = self.audit_path {
            if let Ok(line) = serde_json::to_string(&event) {
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(file, "{line}");
                }
            }
        }

        let _ = self.tx.send(event.clone());
        event
    }

    pub fn trigger_kill(&self, signal: KillSignal) {
        let _ = self.kill_tx.send(signal);
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            swaps: self.counters.swaps.load(Ordering::Relaxed),
            scrubs: self.counters.scrubs.load(Ordering::Relaxed),
            passed: self.counters.passed.load(Ordering::Relaxed),
            blocked_exfils: self.counters.blocked_exfils.load(Ordering::Relaxed),
            kills: self.counters.kills.load(Ordering::Relaxed),
        }
    }

    pub fn history(&self) -> Vec<FlightEvent> {
        self.history.lock().map(|h| h.clone()).unwrap_or_default()
    }
}
