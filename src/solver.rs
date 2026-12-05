//! Multi-Cluster 5G Network Slice Admission Solver, ARP Preemption & Cluster Failover.

use crate::slice::{ResourceVector, SliceSpec};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeCluster {
    pub cluster_id: String,
    pub zone: String,
    pub healthy: bool,
    pub total_capacity: ResourceVector,
    pub allocated: ResourceVector,
}

impl EdgeCluster {
    pub fn available(&self) -> ResourceVector {
        ResourceVector {
            ran_prb_pct: (self.total_capacity.ran_prb_pct - self.allocated.ran_prb_pct).max(0.0),
            backhaul_mbps: self
                .total_capacity
                .backhaul_mbps
                .saturating_sub(self.allocated.backhaul_mbps),
            upf_sessions: self
                .total_capacity
                .upf_sessions
                .saturating_sub(self.allocated.upf_sessions),
            mec_vcpu: self
                .total_capacity
                .mec_vcpu
                .saturating_sub(self.allocated.mec_vcpu),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveSlicePlacement {
    pub spec: SliceSpec,
    pub cluster_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdmissionOutcome {
    pub slice_id: String,
    pub cluster_id: String,
    pub preempted_slices: Vec<String>,
}

#[derive(Debug, Error)]
pub enum SolverError {
    #[error("slice '{0}' already active")]
    DuplicateSlice(String),
    #[error("insufficient multi-cluster capacity for slice '{0}' even after preemption")]
    InsufficientCapacity(String),
    #[error("unknown cluster '{0}'")]
    UnknownCluster(String),
}

/// Thread-safe multi-cluster admission controller with 3GPP ARP preemption & cluster evacuation.
pub struct SlicePlacementSolver {
    clusters: RwLock<Vec<EdgeCluster>>,
    placements: RwLock<HashMap<String, ActiveSlicePlacement>>,
}

impl SlicePlacementSolver {
    pub fn new(initial_clusters: Vec<EdgeCluster>) -> Self {
        Self {
            clusters: RwLock::new(initial_clusters),
            placements: RwLock::new(HashMap::new()),
        }
    }

    /// Admits a slice onto the best healthy cluster, preempting lower-priority slices if needed.
    pub fn admit(&self, spec: SliceSpec) -> Result<AdmissionOutcome, SolverError> {
        let mut clusters = self.clusters.write().expect("clusters lock");
        let mut placements = self.placements.write().expect("placements lock");

        if placements.contains_key(&spec.slice_id) {
            return Err(SolverError::DuplicateSlice(spec.slice_id));
        }

        // Order candidate cluster indices: healthy first, preferred_zone first, most available PRB.
        let mut indices: Vec<usize> = (0..clusters.len())
            .filter(|&i| clusters[i].healthy)
            .collect();
        indices.sort_by(|&a, &b| {
            let za = usize::from(clusters[a].zone != spec.preferred_zone);
            let zb = usize::from(clusters[b].zone != spec.preferred_zone);
            za.cmp(&zb).then_with(|| {
                clusters[b]
                    .available()
                    .ran_prb_pct
                    .total_cmp(&clusters[a].available().ran_prb_pct)
            })
        });

        // 1. Try direct admission without preemption
        for &idx in &indices {
            if spec.demand.fits_within(&clusters[idx].available()) {
                clusters[idx].allocated.add_assign(&spec.demand);
                let cid = clusters[idx].cluster_id.clone();
                placements.insert(
                    spec.slice_id.clone(),
                    ActiveSlicePlacement {
                        spec: spec.clone(),
                        cluster_id: cid.clone(),
                    },
                );
                return Ok(AdmissionOutcome {
                    slice_id: spec.slice_id,
                    cluster_id: cid,
                    preempted_slices: Vec::new(),
                });
            }
        }

        // 2. Try ARP preemption on candidate clusters
        for &idx in &indices {
            let cid = clusters[idx].cluster_id.clone();
            let mut candidates: Vec<ActiveSlicePlacement> = placements
                .values()
                .filter(|p| {
                    p.cluster_id == cid
                        && p.spec.sla.preemptable
                        && p.spec.sla.arp_priority > spec.sla.arp_priority
                })
                .cloned()
                .collect();
            // Preempt lowest priority (highest ARP numeric) first
            candidates.sort_by(|a, b| b.spec.sla.arp_priority.cmp(&a.spec.sla.arp_priority));

            let mut hypothetical_avail = clusters[idx].available();
            let mut chosen = Vec::new();
            for victim in candidates {
                hypothetical_avail.add_assign(&victim.spec.demand);
                chosen.push(victim.spec.slice_id.clone());
                if spec.demand.fits_within(&hypothetical_avail) {
                    for vid in &chosen {
                        if let Some(removed) = placements.remove(vid) {
                            clusters[idx].allocated.sub_assign(&removed.spec.demand);
                        }
                    }
                    clusters[idx].allocated.add_assign(&spec.demand);
                    placements.insert(
                        spec.slice_id.clone(),
                        ActiveSlicePlacement {
                            spec: spec.clone(),
                            cluster_id: cid.clone(),
                        },
                    );
                    return Ok(AdmissionOutcome {
                        slice_id: spec.slice_id,
                        cluster_id: cid,
                        preempted_slices: chosen,
                    });
                }
            }
        }

        Err(SolverError::InsufficientCapacity(spec.slice_id))
    }

    /// Marks `cluster_id` unhealthy and evacuates active slices onto healthy clusters (ARP order).
    pub fn fail_cluster_and_evacuate(
        &self,
        cluster_id: &str,
    ) -> Result<(Vec<AdmissionOutcome>, Vec<String>), SolverError> {
        let evacuated_specs: Vec<SliceSpec>;
        {
            let mut clusters = self.clusters.write().expect("clusters lock");
            let mut placements = self.placements.write().expect("placements lock");
            let Some(target) = clusters.iter_mut().find(|c| c.cluster_id == cluster_id) else {
                return Err(SolverError::UnknownCluster(cluster_id.to_string()));
            };
            target.healthy = false;
            target.allocated = ResourceVector {
                ran_prb_pct: 0.0,
                backhaul_mbps: 0,
                upf_sessions: 0,
                mec_vcpu: 0,
            };

            let victim_ids: Vec<String> = placements
                .values()
                .filter(|p| p.cluster_id == cluster_id)
                .map(|p| p.spec.slice_id.clone())
                .collect();
            let mut specs = Vec::with_capacity(victim_ids.len());
            for id in victim_ids {
                if let Some(p) = placements.remove(&id) {
                    specs.push(p.spec);
                }
            }
            specs.sort_by_key(|s| s.sla.arp_priority);
            evacuated_specs = specs;
        }

        let mut admitted = Vec::new();
        let mut dropped = Vec::new();
        for spec in evacuated_specs {
            let sid = spec.slice_id.clone();
            match self.admit(spec) {
                Ok(outcome) => admitted.push(outcome),
                Err(_) => dropped.push(sid),
            }
        }
        Ok((admitted, dropped))
    }

    pub fn snapshot_clusters(&self) -> Vec<EdgeCluster> {
        self.clusters.read().expect("clusters lock").clone()
    }

    pub fn snapshot_placements(&self) -> Vec<ActiveSlicePlacement> {
        self.placements
            .read()
            .expect("placements lock")
            .values()
            .cloned()
            .collect()
    }
}
