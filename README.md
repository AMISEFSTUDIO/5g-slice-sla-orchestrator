<div align="center">

# 5G Network Slice SLA Orchestrator (`5g-slice-sla-orchestrator`)

**Real-Time 5G S-NSSAI Admission Controller, ARP Preemption Solver, Predictive NWDAF SLA Assurance & Tamper-Evident Web NOC in Rust**

[![CI](https://github.com/AMISEF/5g-slice-sla-orchestrator/actions/workflows/ci.yml/badge.svg)](https://github.com/AMISEF/5g-slice-sla-orchestrator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![Unsafe Forbidden](https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg)](#security-architecture)
[![Author: AMISEF](https://img.shields.io/badge/Author-AMISEF-1f6feb.svg)](https://github.com/AMISEF)

</div>

---

## Overview

5G Standalone (SA) and 5G-Advanced monetization relies on **Network Slicing (`S-NSSAI`: `SST` + `SD`)** to run mission-critical URLLC industrial automation, V2X, MIoT, and high-bandwidth eMBB on shared infrastructure. Without deterministic multi-domain admission control and closed-loop SLA assurance, noisy-neighbor tenants starve critical slices and edge-node failures break contractual SLAs.

**`5g-slice-sla-orchestrator`** is a memory-safe (`#![forbid(unsafe_code)]`) Rust orchestrator providing **Ed25519-signed tenant slice intents**, **multi-cluster ARP preemption solving**, **NWDAF-style predictive SLA breach detection**, a **BLAKE3 hash-chained audit ledger**, **Prometheus `/metrics`**, and an **embedded real-time Web NOC dashboard**.

---

## Architecture

```mermaid
flowchart TB
    Tenant["Enterprise Tenant (Ed25519 Signed S-NSSAI Intent)"] --> RBAC["Tenant RBAC, SST Allowlist & Nonce Guard"]
    RBAC --> Solver["Multi-Cluster Admission Solver & 3GPP ARP Preemption"]
    Solver --> Clusters["Edge Clusters (RAN PRB %, Backhaul Mbps, UPF Sessions, MEC vCPU)"]
    Telemetry["NWDAF / UPF Latency & Loss Probes"] --> SLA["Bucketed p99 Histogram + Predictive Slope FSM"]
    SLA -->|"Early Warning / Breach"| Remediate["Autonomous Remediation + Cluster Evacuation"]
    Solver & SLA & Remediate --> Ledger["Tamper-Evident BLAKE3 Hash-Chained Audit Ledger"]
    Ledger --> NOC["Embedded Web NOC (/) & Prometheus (/metrics)"]
```

---

## Engineering Pillars

- **Security:** Ed25519-signed slice manifests, strict per-tenant SST & ARP-floor RBAC, intent replay nonce guard, `#![forbid(unsafe_code)]`, and a verifiable **BLAKE3** hash-chained SLA compliance ledger.
- **Performance:** Lock-free `DashMap` telemetry windows with zero-allocation 201-bucket latency histograms (`p99` in constant time) evaluating hundreds of thousands of telemetry samples per second.
- **Scalability:** Multi-cluster resource vector scheduling across `ran_prb_pct`, `backhaul_mbps`, `upf_sessions`, and `mec_vcpu` with Prometheus instrumentation.
- **Availability:** Automatic **ARP Preemption** guaranteeing URLLC/Emergency admission under contention, plus priority-ordered **Cluster Evacuation & Failover** when an edge zone fails.

---

## Quick Start

### Build & Run Tests

```bash
git clone https://github.com/AMISEF/5g-slice-sla-orchestrator.git
cd 5g-slice-sla-orchestrator
cargo test --all-targets
```

### Run Live Preemption, Predictive SLA & Failover Demo

```bash
cargo run --release -- demo
cargo run --release -- bench --samples 10000
```

### Launch Live Orchestrator & Web NOC Dashboard

```bash
cargo run --release -- serve --listen 127.0.0.1:8083
```

Open `http://127.0.0.1:8083` in a browser to inspect cluster allocations, live S-NSSAI p99 SLAs, and the BLAKE3 audit chain.

---

## Security & Copyright

- See [SECURITY.md](SECURITY.md) for tenant RBAC, audit-chain guarantees, and private vulnerability reporting.
- Licensed under the **MIT License** — Copyright (c) 2026 **AMISEF**. See [LICENSE](LICENSE).
