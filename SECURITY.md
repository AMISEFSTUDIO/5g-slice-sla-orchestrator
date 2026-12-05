# Security Policy

**Maintainer & Copyright Holder:** AMISEF (`amisef.studio@gmail.com`)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Threat Model & Multi-Tenant Security Controls

`5g-slice-sla-orchestrator` protects multi-tenant 5G Network Slicing control planes (`3GPP TS 28.532`, `TS 23.288`):

1. **Memory Safety (`#![forbid(unsafe_code)]`):** Zero unsafe blocks across admission solving, telemetry ingestion, and HTTP dashboard handling.
2. **Ed25519 Signed Slice Intents & Tenant RBAC:**
   - Slice creation/modification intents are signed with tenant Ed25519 keys, verified against a registered public-key allowlist, and bound to tenant-authorized `S-NSSAI` ranges.
   - Replay nonces prevent stale intent re-submission.
3. **Noisy-Neighbor & Resource Starvation Isolation:**
   - Multi-dimensional capacity admission (`RAN PRB %`, `Backhaul Mbps`, `UPF Sessions`, `MEC vCPU`) with strict ARP priority ordering defends URLLC/Emergency slices against bulk eMBB exhaustion.
4. **Tamper-Evident BLAKE3 Audit Ledger:**
   - Every admission, preemption, SLA warning, and failover event is appended to a cryptographic hash chain (`prev_hash -> entry_hash`), verifiable via `GET /api/audit/verify`.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Report privately to:
- **Contact:** AMISEF (`amisef.studio@gmail.com`)
- Include affected version, impact description, and reproduction steps.

Reports are acknowledged within 48 hours.
