#![forbid(unsafe_code)]
//! # 5G Network Slice SLA Orchestrator (`5g-slice-sla-orchestrator`)
//!
//! Real-time 5G S-NSSAI multi-cluster admission solver, ARP preemption controller,
//! NWDAF-style predictive SLA assurance engine, BLAKE3 hash-chained audit ledger,
//! and embedded Web NOC dashboard.

pub mod assurance;
pub mod server;
pub mod slice;
pub mod solver;
