//! NWDAF-Style Predictive Closed-Loop SLA Assurance & BLAKE3 Hash-Chained Audit Ledger.

use crate::slice::SliceSlaContract;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Telemetry sample ingested from RAN/UPF/NWDAF probes for an active slice.
#[derive(Debug, Clone, Deserialize)]
pub struct SliceTelemetrySample {
    pub slice_id: String,
    pub latency_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SlaHealthState {
    Nominal,
    EarlyWarning,
    Breached,
}

#[derive(Debug, Clone, Serialize)]
pub struct SliceSlaSnapshot {
    pub slice_id: String,
    pub samples: u64,
    pub ewma_latency_ms: f64,
    pub latency_slope_ms: f64,
    pub p99_latency_ms: f64,
    pub ewma_loss_pct: f64,
    pub state: SlaHealthState,
    pub last_remediation: Option<String>,
}

/// Bucketed logarithmic/fixed histogram (0..200ms) for bounded-memory p99 estimation.
#[derive(Debug, Clone)]
struct LatencyHistogram {
    /// 200 buckets of 0.5 ms each (0..100ms), plus overflow bucket 200.
    buckets: [u64; 201],
    total: u64,
}

impl LatencyHistogram {
    fn new() -> Self {
        Self {
            buckets: [0; 201],
            total: 0,
        }
    }

    fn record(&mut self, ms: f64) {
        let idx = ((ms.max(0.0) * 2.0) as usize).min(200);
        self.buckets[idx] += 1;
        self.total += 1;
    }

    fn p99_ms(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let target = ((self.total as f64) * 0.99).ceil() as u64;
        let mut cum = 0u64;
        for (i, &cnt) in self.buckets.iter().enumerate() {
            cum += cnt;
            if cum >= target {
                return (i as f64 + 1.0) * 0.5;
            }
        }
        100.5
    }
}

#[derive(Debug, Clone)]
struct SliceWindow {
    samples: u64,
    ewma_latency_ms: f64,
    prev_ewma_latency_ms: f64,
    ewma_loss_pct: f64,
    hist: LatencyHistogram,
    state: SlaHealthState,
    last_remediation: Option<String>,
}

impl SliceWindow {
    fn new() -> Self {
        Self {
            samples: 0,
            ewma_latency_ms: 0.0,
            prev_ewma_latency_ms: 0.0,
            ewma_loss_pct: 0.0,
            hist: LatencyHistogram::new(),
            state: SlaHealthState::Nominal,
            last_remediation: None,
        }
    }
}

/// Single immutable entry in the tamper-evident BLAKE3 hash-chained SLA audit ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_secs: u64,
    pub slice_id: String,
    pub event: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Tamper-evident hash-chained audit ledger (`prev_hash -> BLAKE3(entry)`).
pub struct AuditLedger {
    entries: RwLock<Vec<AuditEntry>>,
}

impl AuditLedger {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
        }
    }

    pub fn append(
        &self,
        slice_id: impl Into<String>,
        event: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditEntry {
        let mut list = self.entries.write().expect("ledger lock");
        let seq = list.len() as u64 + 1;
        let prev_hash = list
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let timestamp_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let slice_id = slice_id.into();
        let event = event.into();
        let detail = detail.into();
        let entry_hash =
            compute_entry_hash(seq, timestamp_secs, &slice_id, &event, &detail, &prev_hash);

        let entry = AuditEntry {
            seq,
            timestamp_secs,
            slice_id,
            event,
            detail,
            prev_hash,
            entry_hash,
        };
        list.push(entry.clone());
        entry
    }

    pub fn verify_chain(&self) -> bool {
        let list = self.entries.read().expect("ledger lock");
        let mut expected_prev = "0".repeat(64);
        for (i, e) in list.iter().enumerate() {
            if e.seq != (i as u64 + 1) || e.prev_hash != expected_prev {
                return false;
            }
            let recomputed = compute_entry_hash(
                e.seq,
                e.timestamp_secs,
                &e.slice_id,
                &e.event,
                &e.detail,
                &e.prev_hash,
            );
            if recomputed != e.entry_hash {
                return false;
            }
            expected_prev = e.entry_hash.clone();
        }
        true
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let list = self.entries.read().expect("ledger lock");
        list.iter().rev().take(limit).cloned().collect()
    }
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::new()
    }
}

fn compute_entry_hash(
    seq: u64,
    ts: u64,
    slice_id: &str,
    event: &str,
    detail: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seq.to_be_bytes());
    hasher.update(&ts.to_be_bytes());
    hasher.update(slice_id.as_bytes());
    hasher.update(b"|");
    hasher.update(event.as_bytes());
    hasher.update(b"|");
    hasher.update(detail.as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Closed-loop predictive SLA assurance engine tracking all active slices.
pub struct SlaAssuranceEngine {
    windows: DashMap<String, SliceWindow>,
    pub ledger: Arc<AuditLedger>,
}

impl SlaAssuranceEngine {
    pub fn new(ledger: Arc<AuditLedger>) -> Self {
        Self {
            windows: DashMap::new(),
            ledger,
        }
    }

    pub fn ingest(
        &self,
        sample: &SliceTelemetrySample,
        contract: &SliceSlaContract,
    ) -> SliceSlaSnapshot {
        let mut win = self
            .windows
            .entry(sample.slice_id.clone())
            .or_insert_with(SliceWindow::new);

        win.samples += 1;
        if win.samples == 1 {
            win.ewma_latency_ms = sample.latency_ms;
            win.prev_ewma_latency_ms = sample.latency_ms;
            win.ewma_loss_pct = sample.loss_pct;
        } else {
            win.prev_ewma_latency_ms = win.ewma_latency_ms;
            win.ewma_latency_ms = win.ewma_latency_ms * 0.7 + sample.latency_ms * 0.3;
            win.ewma_loss_pct = win.ewma_loss_pct * 0.7 + sample.loss_pct * 0.3;
        }
        win.hist.record(sample.latency_ms);

        let slope = win.ewma_latency_ms - win.prev_ewma_latency_ms;
        let p99 = win.hist.p99_ms();
        let projected_lat = win.ewma_latency_ms + slope.max(0.0) * 2.0;

        let new_state = if p99 > contract.max_p99_latency_ms
            || win.ewma_loss_pct > contract.max_loss_pct
            || sample.jitter_ms > contract.max_jitter_ms * 1.5
        {
            SlaHealthState::Breached
        } else if projected_lat >= contract.max_p99_latency_ms * 0.80 && slope > 0.2 {
            SlaHealthState::EarlyWarning
        } else if win.ewma_latency_ms < contract.max_p99_latency_ms * 0.65 {
            SlaHealthState::Nominal
        } else {
            win.state
        };

        if new_state != win.state {
            win.state = new_state;
            let remediation = match new_state {
                SlaHealthState::EarlyWarning => Some("SCALE_UPF_REPLICA_AND_BOOST_QFI".to_string()),
                SlaHealthState::Breached => {
                    Some("PREEMPT_BEST_EFFORT_AND_REROUTE_SLICE".to_string())
                }
                SlaHealthState::Nominal => Some("RESTORE_NOMINAL_ALLOCATION".to_string()),
            };
            win.last_remediation = remediation.clone();
            self.ledger.append(
                &sample.slice_id,
                format!("SLA_{:?}", new_state).to_uppercase(),
                format!(
                    "p99={p99:.2}ms ewma={:.2}ms slope={slope:.2}ms action={}",
                    win.ewma_latency_ms,
                    remediation.as_deref().unwrap_or("NONE")
                ),
            );
        }

        SliceSlaSnapshot {
            slice_id: sample.slice_id.clone(),
            samples: win.samples,
            ewma_latency_ms: win.ewma_latency_ms,
            latency_slope_ms: slope,
            p99_latency_ms: p99,
            ewma_loss_pct: win.ewma_loss_pct,
            state: win.state,
            last_remediation: win.last_remediation.clone(),
        }
    }

    pub fn snapshots(&self) -> Vec<SliceSlaSnapshot> {
        self.windows
            .iter()
            .map(|e| {
                let w = e.value();
                SliceSlaSnapshot {
                    slice_id: e.key().clone(),
                    samples: w.samples,
                    ewma_latency_ms: w.ewma_latency_ms,
                    latency_slope_ms: w.ewma_latency_ms - w.prev_ewma_latency_ms,
                    p99_latency_ms: w.hist.p99_ms(),
                    ewma_loss_pct: w.ewma_loss_pct,
                    state: w.state,
                    last_remediation: w.last_remediation.clone(),
                }
            })
            .collect()
    }
}
