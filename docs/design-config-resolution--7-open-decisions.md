# Design: Config Resolver Contract + Snapshot Schema

## 7. Open decisions

| # | Decision | Proposal on the table | Owner |
|---|---|---|---|
| D1 | Role vocabulary and display names (`tower`, `home` — is "business" a distinct role or merged with home, per the epic's three-button UI?) | two roles: `tower`, `home` (home/business merged); resolver treats them as opaque strings either way | product |
| D2 | Overlay-on-full-export: keep the v1 refusal or allow merge-into-export after bench validation | v1: refuse + note (§2.4) | repo (v1 rule) → bench (relaxation) |
| D3 | Missing role overlay for an explicitly selected role: soft-proceed with a visible note vs fail the job | soft-proceed (§2.3) | product |
| D4 | Kiosk auto-provision vs wait-for-selection: does plugging in start the default job immediately, or park until the operator picks one of the three buttons? | R2 decides; resolver supports both | product (with R2/#75) |
| D5 | Snapshot retention & pruning (N per serial, max age) and access policy for customer PSKs on the bench host | latest N per serial, prune on capture; N set at sign-off | product (epic follow-up #8) |
| D6 | UI "reveal PSK" affordance (vs mask-only) on an unauthenticated kiosk | v1: mask-only, no reveal | product |
| D7 | MikroTik: route infra-ZTP by model or ask the operator (interacts with the planned infra-ZTP split) | out of this epic; blocks any future MikroTik role support | product (epic follow-up #4) |
| D8 | R7 fleet-data source of truth (netbox?), API access, bench-host connectivity policy | blocked externally | product / external (epic follow-up #9) |
| D9 | Promote `_deep_merge` + full-export heuristic to shared util / class hook exactly as specified in §2.2/§1.2, or fold into epic #69's VendorSpec if #76 lands first | as specified; re-home under VendorSpec when it exists | repo (R1) |

Acceptance per issue #113: with this document merged, R1 (role overlays +
regression suite, §5.3) and R3 (snapshot store, §3) can start without further
design meetings; every hardware-gated cell is enumerated in §6.7 with an owner.
