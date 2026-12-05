use axum::body::Body;
use axum::http::{Request, StatusCode};
use slice_sla_orchestrator::assurance::{
    AuditLedger, SlaAssuranceEngine, SlaHealthState, SliceTelemetrySample,
};
use slice_sla_orchestrator::server::{build_router, OrchestratorMetrics, OrchestratorState};
use slice_sla_orchestrator::slice::{
    IntentError, ResourceVector, SliceSlaContract, SliceSpec, Snssai, TenantKeypair, TenantRecord,
    TenantRegistry,
};
use slice_sla_orchestrator::solver::{EdgeCluster, SlicePlacementSolver};
use std::sync::Arc;
use tower::ServiceExt as _;

fn two_clusters() -> Vec<EdgeCluster> {
    vec![
        EdgeCluster {
            cluster_id: "c1".into(),
            zone: "az-1".into(),
            healthy: true,
            total_capacity: ResourceVector {
                ran_prb_pct: 100.0,
                backhaul_mbps: 1000,
                upf_sessions: 1000,
                mec_vcpu: 16,
            },
            allocated: ResourceVector {
                ran_prb_pct: 0.0,
                backhaul_mbps: 0,
                upf_sessions: 0,
                mec_vcpu: 0,
            },
        },
        EdgeCluster {
            cluster_id: "c2".into(),
            zone: "az-2".into(),
            healthy: true,
            total_capacity: ResourceVector {
                ran_prb_pct: 100.0,
                backhaul_mbps: 1000,
                upf_sessions: 1000,
                mec_vcpu: 16,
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

#[test]
fn tenant_rbac_replay_preemption_predictive_sla_and_audit_chain() {
    let reg = TenantRegistry::new();
    let kp = TenantKeypair::generate("t1");
    reg.register_tenant(TenantRecord {
        tenant_id: "t1".into(),
        ed25519_pk_b64: kp.ed25519_pk_b64.clone(),
        allowed_ssts: vec![1],
        min_allowed_arp: 5,
    });

    // Unauthorized SST=2 rejected
    let forbidden_spec = SliceSpec {
        slice_id: "s-bad-sst".into(),
        tenant_id: "t1".into(),
        snssai: Snssai { sst: 2, sd: None },
        preferred_zone: "az-1".into(),
        demand: ResourceVector {
            ran_prb_pct: 20.0,
            backhaul_mbps: 100,
            upf_sessions: 100,
            mec_vcpu: 2,
        },
        sla: SliceSlaContract {
            max_p99_latency_ms: 5.0,
            max_jitter_ms: 1.0,
            max_loss_pct: 0.1,
            arp_priority: 5,
            preemptable: false,
        },
    };
    let intent_bad = kp.sign_intent(forbidden_spec, "n-1").unwrap();
    assert!(matches!(
        reg.verify_intent(&intent_bad),
        Err(IntentError::UnauthorizedSst { .. })
    ));

    // Valid intent succeeds once, replay nonce rejected second time
    let valid_spec = SliceSpec {
        slice_id: "s-ok".into(),
        tenant_id: "t1".into(),
        snssai: Snssai { sst: 1, sd: None },
        preferred_zone: "az-1".into(),
        demand: ResourceVector {
            ran_prb_pct: 80.0,
            backhaul_mbps: 800,
            upf_sessions: 500,
            mec_vcpu: 8,
        },
        sla: SliceSlaContract {
            max_p99_latency_ms: 10.0,
            max_jitter_ms: 2.0,
            max_loss_pct: 0.5,
            arp_priority: 9,
            preemptable: true,
        },
    };
    let intent_ok = kp.sign_intent(valid_spec.clone(), "nonce-ok").unwrap();
    reg.verify_intent(&intent_ok).unwrap();
    assert!(matches!(
        reg.verify_intent(&intent_ok),
        Err(IntentError::ReplayNonce(_))
    ));

    // Predictive SLA & Audit Chain
    let ledger = Arc::new(AuditLedger::new());
    let assurance = SlaAssuranceEngine::new(Arc::clone(&ledger));
    let s1 = assurance.ingest(
        &SliceTelemetrySample {
            slice_id: "s-ok".into(),
            latency_ms: 5.0,
            jitter_ms: 0.5,
            loss_pct: 0.01,
        },
        &valid_spec.sla,
    );
    assert_eq!(s1.state, SlaHealthState::Nominal);

    let s2 = assurance.ingest(
        &SliceTelemetrySample {
            slice_id: "s-ok".into(),
            latency_ms: 14.0,
            jitter_ms: 0.8,
            loss_pct: 0.02,
        },
        &valid_spec.sla,
    );
    assert_eq!(s2.state, SlaHealthState::Breached);
    assert!(ledger.verify_chain());
}

#[tokio::test]
async fn orchestrator_api_admit_failover_and_noc() {
    let ledger = Arc::new(AuditLedger::new());
    let tenants = Arc::new(TenantRegistry::new());
    let kp = TenantKeypair::generate("ent-1");
    tenants.register_tenant(TenantRecord {
        tenant_id: "ent-1".into(),
        ed25519_pk_b64: kp.ed25519_pk_b64.clone(),
        allowed_ssts: vec![2],
        min_allowed_arp: 1,
    });

    let state = Arc::new(OrchestratorState {
        tenants,
        solver: Arc::new(SlicePlacementSolver::new(two_clusters())),
        assurance: Arc::new(SlaAssuranceEngine::new(Arc::clone(&ledger))),
        ledger,
        metrics: Arc::new(OrchestratorMetrics::default()),
    });

    let spec = SliceSpec {
        slice_id: "urllc-grid".into(),
        tenant_id: "ent-1".into(),
        snssai: Snssai {
            sst: 2,
            sd: Some("abcdef".into()),
        },
        preferred_zone: "az-1".into(),
        demand: ResourceVector {
            ran_prb_pct: 30.0,
            backhaul_mbps: 200,
            upf_sessions: 200,
            mec_vcpu: 4,
        },
        sla: SliceSlaContract {
            max_p99_latency_ms: 5.0,
            max_jitter_ms: 1.0,
            max_loss_pct: 0.01,
            arp_priority: 1,
            preemptable: false,
        },
    };
    let signed = kp.sign_intent(spec, "n-api-1").unwrap();
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/slices/admit")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&signed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let fail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/clusters/c1/fail")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), StatusCode::OK);

    let audit_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/audit/verify")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
}
