//! Axum Control API, Prometheus /metrics & Embedded Live 5G Slice NOC Dashboard.

use crate::assurance::{AuditLedger, SlaAssuranceEngine, SliceTelemetrySample};
use crate::slice::{SignedSliceIntent, TenantRegistry};
use crate::solver::SlicePlacementSolver;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct OrchestratorMetrics {
    pub admissions_total: AtomicU64,
    pub admissions_denied_total: AtomicU64,
    pub preemptions_total: AtomicU64,
    pub cluster_failovers_total: AtomicU64,
    pub telemetry_samples_total: AtomicU64,
}

impl OrchestratorMetrics {
    pub fn render_prometheus(&self, active_slices: usize, ledger_valid: bool) -> String {
        format!(
            concat!(
                "# HELP slice_admissions_total Total admitted 5G network slices\n",
                "# TYPE slice_admissions_total counter\n",
                "slice_admissions_total {}\n",
                "# HELP slice_admissions_denied_total Denied or unauthorized slice intents\n",
                "# TYPE slice_admissions_denied_total counter\n",
                "slice_admissions_denied_total {}\n",
                "# HELP slice_preemptions_total ARP preemptions executed\n",
                "# TYPE slice_preemptions_total counter\n",
                "slice_preemptions_total {}\n",
                "# HELP slice_cluster_failovers_total Edge cluster failovers executed\n",
                "# TYPE slice_cluster_failovers_total counter\n",
                "slice_cluster_failovers_total {}\n",
                "# HELP slice_telemetry_samples_total Ingested NWDAF telemetry samples\n",
                "# TYPE slice_telemetry_samples_total counter\n",
                "slice_telemetry_samples_total {}\n",
                "# HELP slice_active_count Current active slices\n",
                "# TYPE slice_active_count gauge\n",
                "slice_active_count {}\n",
                "# HELP slice_audit_chain_valid Integrity status of BLAKE3 SLA audit ledger\n",
                "# TYPE slice_audit_chain_valid gauge\n",
                "slice_audit_chain_valid {}\n",
            ),
            self.admissions_total.load(Ordering::Relaxed),
            self.admissions_denied_total.load(Ordering::Relaxed),
            self.preemptions_total.load(Ordering::Relaxed),
            self.cluster_failovers_total.load(Ordering::Relaxed),
            self.telemetry_samples_total.load(Ordering::Relaxed),
            active_slices,
            u8::from(ledger_valid),
        )
    }
}

pub struct OrchestratorState {
    pub tenants: Arc<TenantRegistry>,
    pub solver: Arc<SlicePlacementSolver>,
    pub assurance: Arc<SlaAssuranceEngine>,
    pub ledger: Arc<AuditLedger>,
    pub metrics: Arc<OrchestratorMetrics>,
}

#[derive(Serialize)]
struct OverviewPayload {
    clusters: Vec<crate::solver::EdgeCluster>,
    placements: Vec<crate::solver::ActiveSlicePlacement>,
    sla: Vec<crate::assurance::SliceSlaSnapshot>,
    audit_chain_valid: bool,
    recent_audit: Vec<crate::assurance::AuditEntry>,
}

pub fn build_router(state: Arc<OrchestratorState>) -> Router {
    Router::new()
        .route("/", get(noc_dashboard))
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/api/overview", get(overview))
        .route("/api/slices/admit", post(admit_slice))
        .route("/api/telemetry", post(ingest_telemetry))
        .route("/api/clusters/{id}/fail", post(fail_cluster))
        .route("/api/audit/verify", get(verify_audit))
        .with_state(state)
}

async fn noc_dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({"status": "UP", "service": "5g-slice-sla-orchestrator"}))
}

async fn metrics(State(st): State<Arc<OrchestratorState>>) -> impl IntoResponse {
    let active = st.solver.snapshot_placements().len();
    let valid = st.ledger.verify_chain();
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        st.metrics.render_prometheus(active, valid),
    )
}

async fn overview(State(st): State<Arc<OrchestratorState>>) -> impl IntoResponse {
    Json(OverviewPayload {
        clusters: st.solver.snapshot_clusters(),
        placements: st.solver.snapshot_placements(),
        sla: st.assurance.snapshots(),
        audit_chain_valid: st.ledger.verify_chain(),
        recent_audit: st.ledger.recent(25),
    })
}

async fn admit_slice(
    State(st): State<Arc<OrchestratorState>>,
    Json(intent): Json<SignedSliceIntent>,
) -> impl IntoResponse {
    if let Err(err) = st.tenants.verify_intent(&intent) {
        st.metrics
            .admissions_denied_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": err.to_string()})),
        );
    }

    match st.solver.admit(intent.spec.clone()) {
        Ok(outcome) => {
            st.metrics.admissions_total.fetch_add(1, Ordering::Relaxed);
            if !outcome.preempted_slices.is_empty() {
                st.metrics
                    .preemptions_total
                    .fetch_add(outcome.preempted_slices.len() as u64, Ordering::Relaxed);
            }
            st.ledger.append(
                &outcome.slice_id,
                "SLICE_ADMITTED",
                format!(
                    "cluster={} sst={} arp={} preempted={:?}",
                    outcome.cluster_id,
                    intent.spec.snssai.sst,
                    intent.spec.sla.arp_priority,
                    outcome.preempted_slices
                ),
            );
            (
                StatusCode::CREATED,
                Json(serde_json::to_value(outcome).unwrap_or_default()),
            )
        }
        Err(err) => {
            st.metrics
                .admissions_denied_total
                .fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": err.to_string()})),
            )
        }
    }
}

async fn ingest_telemetry(
    State(st): State<Arc<OrchestratorState>>,
    Json(sample): Json<SliceTelemetrySample>,
) -> impl IntoResponse {
    let placements = st.solver.snapshot_placements();
    let Some(found) = placements
        .into_iter()
        .find(|p| p.spec.slice_id == sample.slice_id)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(
                serde_json::json!({"error": format!("active slice '{}' not found", sample.slice_id)}),
            ),
        );
    };
    st.metrics
        .telemetry_samples_total
        .fetch_add(1, Ordering::Relaxed);
    let snap = st.assurance.ingest(&sample, &found.spec.sla);
    (
        StatusCode::OK,
        Json(serde_json::to_value(snap).unwrap_or_default()),
    )
}

async fn fail_cluster(
    State(st): State<Arc<OrchestratorState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match st.solver.fail_cluster_and_evacuate(&id) {
        Ok((admitted, dropped)) => {
            st.metrics
                .cluster_failovers_total
                .fetch_add(1, Ordering::Relaxed);
            st.ledger.append(
                &id,
                "CLUSTER_FAILOVER",
                format!("relocated={} dropped={:?}", admitted.len(), dropped),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({"relocated": admitted, "dropped": dropped})),
            )
        }
        Err(err) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": err.to_string()})),
        ),
    }
}

async fn verify_audit(State(st): State<Arc<OrchestratorState>>) -> impl IntoResponse {
    let valid = st.ledger.verify_chain();
    Json(serde_json::json!({
        "chain_valid": valid,
        "entries": st.ledger.recent(50)
    }))
}

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>5G Network Slice SLA NOC — AMISEF</title>
<style>
  body { font-family: system-ui, sans-serif; background:#0d1117; color:#e6edf3; margin:0; padding:24px; }
  h1 { color:#58a6ff; margin-top:0; }
  .grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; margin-bottom:20px; }
  .card { background:#161b22; border:1px solid #30363d; border-radius:10px; padding:16px; }
  .badge { padding:2px 8px; border-radius:12px; font-size:12px; font-weight:600; }
  .ok { background:#1f6feb; color:#fff; }
  .warn { background:#d29922; color:#000; }
  .bad { background:#f85149; color:#fff; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #21262d; }
</style>
</head>
<body>
  <h1>5G S-NSSAI Network Slice SLA NOC <small style="color:#8b949e">by AMISEF</small></h1>
  <div id="status">Loading telemetry...</div>
  <div class="grid" id="clusters"></div>
  <div class="card">
    <h3>Active Slices & Predictive SLA</h3>
    <table id="slices"><thead><tr><th>Slice ID</th><th>SST</th><th>Cluster</th><th>ARP</th><th>p99 (ms)</th><th>State</th><th>Remediation</th></tr></thead><tbody></tbody></table>
  </div>
  <div class="card" style="margin-top:16px;">
    <h3>BLAKE3 Hash-Chained Audit Ledger</h3>
    <table id="audit"><thead><tr><th>#</th><th>Slice</th><th>Event</th><th>Detail</th><th>Hash</th></tr></thead><tbody></tbody></table>
  </div>
<script>
async function refresh() {
  const res = await fetch('/api/overview');
  const d = await res.json();
  document.getElementById('status').innerHTML = 'Audit Ledger Integrity: ' +
    (d.audit_chain_valid ? '<span class="badge ok">VERIFIED</span>' : '<span class="badge bad">TAMPERED</span>');
  document.getElementById('clusters').innerHTML = d.clusters.map(c =>
    `<div class="card"><h4>${c.cluster_id} (${c.zone}) <span class="badge ${c.healthy?'ok':'bad'}">${c.healthy?'HEALTHY':'FAILED'}</span></h4>
     <div>RAN PRB: ${c.allocated.ran_prb_pct.toFixed(1)}% / ${c.total_capacity.ran_prb_pct}%</div>
     <div>Backhaul: ${c.allocated.backhaul_mbps} / ${c.total_capacity.backhaul_mbps} Mbps</div>
     <div>UPF Sessions: ${c.allocated.upf_sessions} / ${c.total_capacity.upf_sessions}</div></div>`
  ).join('');
  const slaMap = Object.fromEntries(d.sla.map(s => [s.slice_id, s]));
  document.querySelector('#slices tbody').innerHTML = d.placements.map(p => {
    const s = slaMap[p.spec.slice_id] || {p99_latency_ms:0, state:'NOMINAL', last_remediation:'-'};
    const cls = s.state==='BREACHED'?'bad':(s.state==='EARLY_WARNING'?'warn':'ok');
    return `<tr><td>${p.spec.slice_id}</td><td>${p.spec.snssai.sst}</td><td>${p.cluster_id}</td><td>${p.spec.sla.arp_priority}</td><td>${s.p99_latency_ms.toFixed(2)}</td><td><span class="badge ${cls}">${s.state}</span></td><td>${s.last_remediation||'-'}</td></tr>`;
  }).join('');
  document.querySelector('#audit tbody').innerHTML = d.recent_audit.map(a =>
    `<tr><td>${a.seq}</td><td>${a.slice_id}</td><td>${a.event}</td><td>${a.detail}</td><td><code>${a.entry_hash.slice(0,16)}...</code></td></tr>`
  ).join('');
}
refresh(); setInterval(refresh, 2000);
</script>
</body>
</html>"#;
