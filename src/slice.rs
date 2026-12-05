//! 3GPP S-NSSAI Slice Models, Ed25519 Tenant Manifests & Tenant RBAC Verification.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

/// 3GPP Slice Service Type (`SST`) + Slice Differentiator (`SD`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Snssai {
    /// `1` = eMBB, `2` = URLLC, `3` = MIoT, `4` = V2X, `5` = HMTC.
    pub sst: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sd: Option<String>,
}

impl Snssai {
    pub fn canonical_id(&self) -> String {
        match &self.sd {
            Some(sd) => format!("sst:{}-sd:{sd}", self.sst),
            None => format!("sst:{}", self.sst),
        }
    }
}

/// Multi-dimensional 5G slice capacity vector (RAN + Transport + UPF + MEC).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ResourceVector {
    /// RAN Physical Resource Block share (`0.0..=100.0` %).
    pub ran_prb_pct: f64,
    /// Transport backhaul bandwidth in Mbps.
    pub backhaul_mbps: u64,
    /// Active PDU sessions budget.
    pub upf_sessions: u64,
    /// Edge MEC vCPU cores.
    pub mec_vcpu: u32,
}

impl ResourceVector {
    pub fn fits_within(&self, avail: &ResourceVector) -> bool {
        self.ran_prb_pct <= avail.ran_prb_pct + 1e-6
            && self.backhaul_mbps <= avail.backhaul_mbps
            && self.upf_sessions <= avail.upf_sessions
            && self.mec_vcpu <= avail.mec_vcpu
    }

    pub fn add_assign(&mut self, other: &ResourceVector) {
        self.ran_prb_pct += other.ran_prb_pct;
        self.backhaul_mbps = self.backhaul_mbps.saturating_add(other.backhaul_mbps);
        self.upf_sessions = self.upf_sessions.saturating_add(other.upf_sessions);
        self.mec_vcpu = self.mec_vcpu.saturating_add(other.mec_vcpu);
    }

    pub fn sub_assign(&mut self, other: &ResourceVector) {
        self.ran_prb_pct = (self.ran_prb_pct - other.ran_prb_pct).max(0.0);
        self.backhaul_mbps = self.backhaul_mbps.saturating_sub(other.backhaul_mbps);
        self.upf_sessions = self.upf_sessions.saturating_sub(other.upf_sessions);
        self.mec_vcpu = self.mec_vcpu.saturating_sub(other.mec_vcpu);
    }
}

/// Contractual SLA target & 3GPP Allocation and Retention Priority (`ARP`: 1 = highest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceSlaContract {
    pub max_p99_latency_ms: f64,
    pub max_jitter_ms: f64,
    pub max_loss_pct: f64,
    /// 3GPP ARP priority (`1` highest .. `15` lowest).
    pub arp_priority: u8,
    pub preemptable: bool,
}

/// Desired slice specification submitted by an enterprise or vertical tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceSpec {
    pub slice_id: String,
    pub tenant_id: String,
    pub snssai: Snssai,
    pub preferred_zone: String,
    pub demand: ResourceVector,
    pub sla: SliceSlaContract,
}

/// Cryptographically signed slice intent manifest preventing unauthorized slice escalation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSliceIntent {
    pub spec: SliceSpec,
    pub nonce: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub ed25519_pk_b64: String,
    /// Allowed SST categories for this tenant (e.g. `[1, 2]`).
    pub allowed_ssts: Vec<u8>,
    /// Minimum numeric ARP priority allowed (prevents unprivileged tenants claiming ARP=1).
    pub min_allowed_arp: u8,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TenantKeypair {
    pub tenant_id: String,
    pub ed25519_pk_b64: String,
    pub ed25519_sk_b64: String,
}

impl TenantKeypair {
    pub fn generate(tenant_id: impl Into<String>) -> Self {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();
        Self {
            tenant_id: tenant_id.into(),
            ed25519_pk_b64: STANDARD.encode(pk.to_bytes()),
            ed25519_sk_b64: STANDARD.encode(sk.to_bytes()),
        }
    }

    pub fn sign_intent(
        &self,
        spec: SliceSpec,
        nonce: impl Into<String>,
    ) -> Result<SignedSliceIntent, IntentError> {
        let nonce = nonce.into();
        let payload = canonical_intent_bytes(&spec, &nonce)?;
        let mut sk_bytes: [u8; 32] = STANDARD
            .decode(&self.ed25519_sk_b64)
            .map_err(|e| IntentError::Crypto(e.to_string()))?
            .try_into()
            .map_err(|_| IntentError::Crypto("invalid ed25519 sk len".into()))?;
        let sk = SigningKey::from_bytes(&sk_bytes);
        sk_bytes.zeroize();
        let sig = sk.sign(&payload);
        Ok(SignedSliceIntent {
            spec,
            nonce,
            signature_b64: STANDARD.encode(sig.to_bytes()),
        })
    }
}

#[derive(Debug, Error)]
pub enum IntentError {
    #[error("unknown tenant '{0}'")]
    UnknownTenant(String),
    #[error("tenant '{tenant}' is not authorized for SST {sst}")]
    UnauthorizedSst { tenant: String, sst: u8 },
    #[error("tenant '{tenant}' requested ARP {requested} above privilege floor {floor}")]
    UnauthorizedArp {
        tenant: String,
        requested: u8,
        floor: u8,
    },
    #[error("duplicate intent replay nonce '{0}'")]
    ReplayNonce(String),
    #[error("invalid Ed25519 signature or encoding: {0}")]
    Crypto(String),
}

/// Zero-Trust Tenant Registry validating signed slice intents and RBAC quotas.
pub struct TenantRegistry {
    tenants: DashMap<String, TenantRecord>,
    seen_nonces: DashMap<String, ()>,
}

impl TenantRegistry {
    pub fn new() -> Self {
        Self {
            tenants: DashMap::new(),
            seen_nonces: DashMap::new(),
        }
    }

    pub fn register_tenant(&self, record: TenantRecord) {
        self.tenants.insert(record.tenant_id.clone(), record);
    }

    pub fn verify_intent(&self, intent: &SignedSliceIntent) -> Result<(), IntentError> {
        let tenant = self
            .tenants
            .get(&intent.spec.tenant_id)
            .ok_or_else(|| IntentError::UnknownTenant(intent.spec.tenant_id.clone()))?;

        if !tenant.allowed_ssts.contains(&intent.spec.snssai.sst) {
            return Err(IntentError::UnauthorizedSst {
                tenant: tenant.tenant_id.clone(),
                sst: intent.spec.snssai.sst,
            });
        }
        if intent.spec.sla.arp_priority < tenant.min_allowed_arp {
            return Err(IntentError::UnauthorizedArp {
                tenant: tenant.tenant_id.clone(),
                requested: intent.spec.sla.arp_priority,
                floor: tenant.min_allowed_arp,
            });
        }

        let pk_bytes: [u8; 32] = STANDARD
            .decode(&tenant.ed25519_pk_b64)
            .map_err(|e| IntentError::Crypto(e.to_string()))?
            .try_into()
            .map_err(|_| IntentError::Crypto("invalid ed25519 pk len".into()))?;
        let pk =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| IntentError::Crypto(e.to_string()))?;

        let sig_bytes: [u8; 64] = STANDARD
            .decode(&intent.signature_b64)
            .map_err(|e| IntentError::Crypto(e.to_string()))?
            .try_into()
            .map_err(|_| IntentError::Crypto("invalid signature len".into()))?;
        let sig = Signature::from_bytes(&sig_bytes);

        let payload = canonical_intent_bytes(&intent.spec, &intent.nonce)?;
        pk.verify(&payload, &sig)
            .map_err(|_| IntentError::Crypto("Ed25519 intent signature invalid".into()))?;

        if self.seen_nonces.len() > 100_000 {
            let keys: Vec<String> = self
                .seen_nonces
                .iter()
                .take(10_000)
                .map(|e| e.key().clone())
                .collect();
            for k in keys {
                self.seen_nonces.remove(&k);
            }
        }
        let nonce_key = format!("{}:{}", intent.spec.tenant_id, intent.nonce);
        if self.seen_nonces.insert(nonce_key, ()).is_some() {
            return Err(IntentError::ReplayNonce(intent.nonce.clone()));
        }

        Ok(())
    }
}

impl Default for TenantRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn canonical_intent_bytes(spec: &SliceSpec, nonce: &str) -> Result<Vec<u8>, IntentError> {
    let json = serde_json::to_vec(spec).map_err(|e| IntentError::Crypto(e.to_string()))?;
    let mut out = Vec::with_capacity(json.len() + nonce.len() + 24);
    out.extend_from_slice(b"5G-SLICE-INTENT-V1:");
    out.extend_from_slice(nonce.as_bytes());
    out.push(b':');
    out.extend_from_slice(&json);
    Ok(out)
}
