# Documentation Map

Quick index of maintained operator, reference, and contributor documentation for the Network Provisioner.

## Operator Setup and Runbooks

- [README](../README.md) — Overview, hardware list, quick start, and local test commands.
- [Host Setup](HOST_SETUP.md) — Recommended ThinkPad Yoga 11e hardware, SSH access, code deployment, `/etc` vs `/opt` config paths, and systemd capabilities.
- [Single-Port (No-Switch) Setup](single-port-setup.md) — Direct-connect ThinkPad and field-kit setup (`network.mode: simple`).
- [Kiosk Architecture](KIOSK_ARCHITECTURE.md) — Boot chain, companion services, DPMS sleep/wake, and auto-rotate.
- [Branching & Deployment Contract](BRANCHING.md) — `main` vs `production`, promotion smoke checklist, deploy guardrails, and rollback.
- [Live Deployment and Hardware Test SOP](live-testing-sop.md) — Operator procedure for feature-branch bench deploy, live test, and rollback.
- [Troubleshooting](TROUBLESHOOTING.md) — Diagnostics for detection, credentials, stuck runs, VLAN binding, web UI, and logs.
- [WISP-Reach SOP](wisp-reach-sop.md) — macOS USB Ethernet helper setup and recovery ([source README](../tools/wisp-reach/README.md)).
- [Scripts Index](../scripts/README.md) — Setup, switch, network, and repository check scripts.
- Printable bench labels: [host label](label-pi.html) and [switch label](label-switch.html).

## API, CLI, and Configuration Reference

- [REST API & WebSocket Reference](API.md) — HTTP endpoints under `/api` (plus root `/health`), WebSocket `/ws/status`, and FastAPI OpenAPI (`/docs`, `/redoc`).
- [CLI Reference](CLI.md) — Installed entrypoints (`provisioner`, `provisioner-cli`, `provisioner-web`) and subcommands.
- [Annotated Default Config](../config.yaml) and [Example Manifest](../manifest.yaml.example).
- [Example Config Templates](../examples/configs/README.md) — Directory layout and `mode_config.py` placeholder rules.

## Vendor Hardware Reference

- [Vendor Hardware Notes](VENDOR_HARDWARE_NOTES.md) — Tachyon 1.15.x config/reboot behavior and index of verified hardware behavior.
- [Cambium ePMP Config API Reference](cambium-config.md) — Confirmed LuCI endpoints, dual-bank firmware upload, scan-width policy, and PTP profiles.
- [MikroTik Netinstall + Auto-Provisioning](mikrotik-netinstall.md) — BOOTP detection, RouterOS 7.22+ `-sm`/`-s` pipeline, and host requirements.
- [MikroTik Business Wired Profiles](business-wired-profiles.md) — hEX S business router and switch VLAN profiles.
- [MikroTik GPEN21 SwOS Lite Notes](gpen21-swos-lite.md) — SwOS Lite HTTP field map and firmware update flow.
- [Tarana G1 Protocol Reference](tarana-protocol.md) — gRPC-Web and gNOI streaming wire format.
- [Ubiquiti Wave Configuration](wave-credentials-configuration.md) — HAR-verified Wave REST endpoints and firmware variant map.

## Architecture, Standards, and Evidence

- [Provisioning North Star](PROVISIONING_NORTH_STAR.md) — SM baseline invariant, family vs role, field ownership, and qualification rules.
- [Development Standards](../STANDARDS.md) — VLAN isolation, interface binding, handler contract, UI standards, security, and code layout.
- [Vendor Isolation Architecture](ARCHITECTURE_ISOLATION_REVIEW.md) — Current `VendorSpec` single-source registry architecture.
- [Handler Development Guide](HANDLER_DEVELOPMENT.md) — Handler properties, class traits, site-role overlays, and adding a vendor or model.
- [Bench Evidence SOP](BENCH_EVIDENCE.md) — Redacted fixtures vs host raw captures, manifest rules, and acceptance protocol.
- [Evidence Capture Runbook](EVIDENCE_RUNBOOK.md) — Per-vendor laptop capture steps.
- [Contributing Evidence](EVIDENCE_CONTRIBUTING.md) — Issue-to-PR evidence workflow.
- [New Hardware Provisioning SOP](hardware-provisioning-sop.md) — End-to-end hardware audit, bench validation, and rollback procedure.
- [Bench Evidence Index](../bench-evidence/README.md) and [Capture Inventory](../bench-evidence/INVENTORY.md).
- [Self-Heal Reboot Lab Proof](SELF_HEAL_REBOOT_LAB_PROOF.md) — Operator lab verification for `provisioner-cli reboot-verify`.
- [Bench Access for Agents](bench-agent-access.md) — Operator-directed interactive agent read-back and PoE-cycle boundaries.

## Historical Records, Validation Logs, and Design Plans

Dated bench validation reports and historical plans are retained for provenance and should not override current SOPs above:

- Dated bench/reconciliation logs (September 2026): [302](302-validation-2026-09-10.md), [303L](303l-validation-2026-09-09.md), [303X](303x-validation-2026-09-10.md), [4625](4625-validation-2026-09-10.md), [Cambium](cambium-validation-2026-09-10.md), [hEX S](hex-s-validation-2026-09-10.md), [Reconciliation](RECONCILIATION_2026-09-10.md), [Evidence Intake](evidence-intake-2026-09-09.md), [Evidence Handoff](EVIDENCE_HANDOFF.md).
- Architecture designs and epic trackers: [Config Resolution Design](design-config-resolution.md), [Config Resolution Epic](epic-config-resolution.md), [Vendor Isolation Epic](epic-vendor-isolation-refactor.md), [Contribution Readiness Epic](epic-contribution-readiness.md), [Ops Config Handoff](ops-config-handoff.md), [First-Setup Plan](FIRST_SETUP_PLAN.md), [AP Config Plan](plan-ap-config.md), [Screenshot Guide](SCREENSHOTS.md).
