# Epic: Config Resolution & Provisioning Profiles

## Stories

| Story | Issue | Size | Depends on | Hardware-gated? |
|---|---|---|---|---|
| R0 — Design: resolver contract + snapshot schema | #113 | M | — (start now) | no (flags only) |
| R1 — Site-role overlays (tower vs home/business) | #114 | M | R0; prefer after #71–#74 | no |
| R2 — Kiosk operator flow (job type + picker) | #115 | M | R0, R1, R3; coord. #75 | **yes — touchscreen** |
| R3 — Snapshot store | #116 | M | R0 | no |
| R4 — Snapshot capture via handler trait | #117 | M/L | R0, R3; generalizes #44/#45/#46 | **yes — per vendor** |
| R5 — AP replacement (SSID/key) | #118 | M/L | R0, R1, R3, R4 | **yes — per vendor** |
| R6 — PTP A/B replacement (link identity) | #119 | L | R5 | **yes — per vendor** |
| R7 — Fleet-data import fallback (netbox) | #120 | L | external decisions | n/a (blocked) |

Sequencing: **R0 now** (parallel with epic #69 Phase 1) → R1 + R3 in parallel → R4 → R2 → R5 → R6. R7 when unblocked.
