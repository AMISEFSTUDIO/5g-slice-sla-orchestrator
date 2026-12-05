#![forbid(unsafe_code)]

use anyhow::Result;
use clap::{Parser, Subcommand};
use slice_sla_orchestrator::assurance::{AuditLedger, SlaAssuranceEngine, SliceTelemetrySample};
use slice_sla_orchestrator::server::{build_router, OrchestratorMetrics, OrchestratorState};
use slice_sla_orchestrator::slice::{
    ResourceVector, SliceSlaContract, SliceSpec, Snssai, TenantKeypair, TenantRecord,
    TenantRegistry,
};
use slice_sla_orchestrator::solver::{EdgeCluster, SlicePlacementSolver};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "5g-slice-orchestrator",
    version,
    author = "AMISEF",
    about = "5G Network Slice (S-NSSAI) Admission Controller, Predictive SLA Engine & Web NOC"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate an Ed25519 tenant signing keypair for zero-trust slice intents
    Keygen {
        #[arg(long)]
        tenant_id: String,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Run the live 5G Slice SLA Orchestrator API + embedded Web NOC dashboard
    Serve {
        #[arg(short, long, default_value = "127.0.0.1:8083")]
        listen: SocketAddr,
    },
    /// Run an end-to-end multi-cluster preemption, predictive SLA & failover demo
    Demo,
    /// Benchmark admission solver + BLAKE3 audit ledger throughput
    Bench {
        #[arg(long, default_value_t = 10_000)]
        samples: usize,
    },
}

fn default_clusters() -> Vec<EdgeCluster> {
    vec![
        EdgeCluster {
            cluster_id: "edge-tehran-1".into(),
            zone: "az-1".into(),
            healthy: true,
            total_capacity: ResourceVector {
                ran_prb_pct: 100.0,
                backhaul_mbps: 10_000,
                upf_sessions: 100_000,
                mec_vcpu: 64,
            },
            allocated: ResourceVector {
                ran_prb_pct: 0.0,
                backhaul_mbps: 0,
                upf_sessions: 0,
                mec_vcpu: 0,
            },
        },
        EdgeCluster {
            cluster_id: "edge-tehran-2".into(),
            zone: "az-2".into(),
            healthy: true,
            total_capacity: ResourceVector {
                ran_prb_pct: 100.0,
                backhaul_mbps: 10_000,
                upf_sessions: 100_000,
                mec_vcpu: 64,
            },
            allocated: ResourceVector {
                ran_prb_pct: 0.0,
                backhaul_mbps: 0,
                upf_sessions: 0,
                mec_vcpu: 0,
            },
        },
    ]
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen { tenant_id, out } => {
            let kp = TenantKeypair::generate(tenant_id);
            fs::write(&out, serde_json::to_string_pretty(&kp)?)?;
            println!("Generated tenant Ed25519 keypair at {}", out.display());
            println!("Public key (base64): {}", kp.ed25519_pk_b64);
        }
        Commands::Serve { listen } => {
            let state = Arc::new(build_seeded_state());
            let listener = TcpListener::bind(listen).await?;
            println!("5G Slice SLA Orchestrator & Web NOC running at http://{listen}");
            axum::serve(listener, build_router(state)).await?;
        }
        Commands::Demo => run_demo()?,
        Commands::Bench { samples } => run_bench(samples)?,
    }
    Ok(())
}

fn build_seeded_state() -> OrchestratorState {
    let ledger = Arc::new(AuditLedger::new());
    let state = OrchestratorState {
        tenants: Arc::new(TenantRegistry::new()),
        solver: Arc::new(SlicePlacementSolver::new(default_clusters())),
        assurance: Arc::new(SlaAssuranceEngine::new(Arc::clone(&ledger))),
        ledger,
        metrics: Arc::new(OrchestratorMetrics::default()),
    };
    let demo_kp = TenantKeypair::generate("factory-corp");
    state.tenants.register_tenant(TenantRecord {
        tenant_id: "factory-corp".into(),
        ed25519_pk_b64: demo_kp.ed25519_pk_b64.clone(),
        allowed_ssts: vec![1, 2, 3],
        min_allowed_arp: 1,
    });
    state
}

fn run_demo() -> Result<()> {
    println!("=== 5G Network Slice (S-NSSAI) SLA Orchestrator Demo ===");
    let ledger = Arc::new(AuditLedger::new());
    let tenants = TenantRegistry::new();
    let solver = SlicePlacementSolver::new(default_clusters());
    let assurance = SlaAssuranceEngine::new(Arc::clone(&ledger));

    let media_kp = TenantKeypair::generate("media-tenant");
    let factory_kp = TenantKeypair::generate("urllc-factory");
    tenants.register_tenant(TenantRecord {
        tenant_id: "media-tenant".into(),
        ed25519_pk_b64: media_kp.ed25519_pk_b64.clone(),
        allowed_ssts: vec![1],
        min_allowed_arp: 8,
    });
    tenants.register_tenant(TenantRecord {
        tenant_id: "urllc-factory".into(),
        ed25519_pk_b64: factory_kp.ed25519_pk_b64.clone(),
        allowed_ssts: vec![1, 2],
        min_allowed_arp: 1,
    });

    // 1. Fill az-1 with preemptable eMBB media slice
    let embb_spec = SliceSpec {
        slice_id: "slice-embb-video".into(),
        tenant_id: "media-tenant".into(),
        snssai: Snssai {
            sst: 1,
            sd: Some("000101".into()),
        },
        preferred_zone: "az-1".into(),
        demand: ResourceVector {
            ran_prb_pct: 75.0,
            backhaul_mbps: 6000,
            upf_sessions: 40_000,
            mec_vcpu: 40,
        },
        sla: SliceSlaContract {
            max_p99_latency_ms: 40.0,
            max_jitter_ms: 10.0,
            max_loss_pct: 1.0,
            arp_priority: 10,
            preemptable: true,
        },
    };
    let signed_embb = media_kp.sign_intent(embb_spec.clone(), "n-1")?;
    tenants.verify_intent(&signed_embb)?;
    let out1 = solver.admit(embb_spec.clone())?;
    ledger.append(
        &out1.slice_id,
        "SLICE_ADMITTED",
        format!("cluster={}", out1.cluster_id),
    );
    println!("[1a] Admitted eMBB slice on {}", out1.cluster_id);

    let mut embb_az2 = embb_spec;
    embb_az2.slice_id = "slice-embb-video-az2".into();
    embb_az2.preferred_zone = "az-2".into();
    let signed_embb2 = media_kp.sign_intent(embb_az2.clone(), "n-1b")?;
    tenants.verify_intent(&signed_embb2)?;
    let out1b = solver.admit(embb_az2)?;
    ledger.append(
        &out1b.slice_id,
        "SLICE_ADMITTED",
        format!("cluster={}", out1b.cluster_id),
    );
    println!("[1b] Admitted eMBB slice on {}", out1b.cluster_id);

    // 2. Signed URLLC Factory Safety slice (ARP=1, 45% PRB) forces preemption of eMBB on az-1
    let urllc_spec = SliceSpec {
        slice_id: "slice-urllc-robotics".into(),
        tenant_id: "urllc-factory".into(),
        snssai: Snssai {
            sst: 2,
            sd: Some("000201".into()),
        },
        preferred_zone: "az-1".into(),
        demand: ResourceVector {
            ran_prb_pct: 45.0,
            backhaul_mbps: 2000,
            upf_sessions: 5_000,
            mec_vcpu: 16,
        },
        sla: SliceSlaContract {
            max_p99_latency_ms: 5.0,
            max_jitter_ms: 1.0,
            max_loss_pct: 0.01,
            arp_priority: 1,
            preemptable: false,
        },
    };
    let signed_urllc = factory_kp.sign_intent(urllc_spec.clone(), "n-2")?;
    tenants.verify_intent(&signed_urllc)?;
    let out2 = solver.admit(urllc_spec.clone())?;
    ledger.append(
        &out2.slice_id,
        "SLICE_ADMITTED_PREEMPT",
        format!(
            "cluster={} preempted={:?}",
            out2.cluster_id, out2.preempted_slices
        ),
    );
    println!(
        "[2] Admitted URLLC slice on {} (preempted: {:?})",
        out2.cluster_id, out2.preempted_slices
    );

    // 3. Predictive NWDAF telemetry ramp -> EarlyWarning -> Breached remediation
    for lat in [2.1, 3.3, 4.4, 5.8] {
        let snap = assurance.ingest(
            &SliceTelemetrySample {
                slice_id: "slice-urllc-robotics".into(),
                latency_ms: lat,
                jitter_ms: 0.4,
                loss_pct: 0.005,
            },
            &urllc_spec.sla,
        );
        println!(
            "[3] Telemetry lat={lat:.1}ms -> state={:?}, p99={:.1}ms, action={:?}",
            snap.state, snap.p99_latency_ms, snap.last_remediation
        );
    }

    // 4. Cluster edge-tehran-1 fails -> evacuate URLLC slice to edge-tehran-2
    let (relocated, dropped) = solver.fail_cluster_and_evacuate("edge-tehran-1")?;
    ledger.append(
        "edge-tehran-1",
        "CLUSTER_FAILOVER",
        format!("relocated={} dropped={:?}", relocated.len(), dropped),
    );
    println!(
        "[4] Cluster edge-tehran-1 failed -> relocated {} slice(s) cleanly (dropped={})",
        relocated.len(),
        dropped.len()
    );
    println!(
        "[5] BLAKE3 Audit Ledger Chain Verified: {}",
        ledger.verify_chain()
    );
    Ok(())
}

fn run_bench(samples: usize) -> Result<()> {
    let ledger = Arc::new(AuditLedger::new());
    let assurance = SlaAssuranceEngine::new(Arc::clone(&ledger));
    let sla = SliceSlaContract {
        max_p99_latency_ms: 10.0,
        max_jitter_ms: 2.0,
        max_loss_pct: 0.1,
        arp_priority: 2,
        preemptable: false,
    };
    let t0 = Instant::now();
    for i in 0..samples {
        std::hint::black_box(assurance.ingest(
            std::hint::black_box(&SliceTelemetrySample {
                slice_id: "slice-bench".into(),
                latency_ms: 2.0 + ((i % 7) as f64) * 0.5,
                jitter_ms: 0.3,
                loss_pct: 0.01,
            }),
            &sla,
        ));
    }
    let secs = t0.elapsed().as_secs_f64().max(1e-6);
    println!(
        "[BENCH] {samples} NWDAF SLA telemetry evaluations in {:.3}s ({:.0} samples/s)",
        secs,
        samples as f64 / secs
    );
    Ok(())
}
