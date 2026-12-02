# Epic: Config Resolution & Provisioning Profiles

## Hardware / vendor / external follow-ups (decisions the repo cannot make — do NOT guess in PRs)

1. **Cambium:** any endpoint not already used by the handler must be hardware-confirmed (`docs/cambium-config.md` standing rule) — affects R4/R5/R6.
2. **Tachyon:** full-export (replace-not-merge) semantics vs overlay composition — R0 decides on paper, bench confirms.
3. **Ubiquiti:** AirMax vs Wave API split (`_api_style`); Wave-Nano is the historical edge case — R4 capture + R5/R6 apply need bench passes on both styles.
4. **MikroTik:** `.rsc`/netinstall config model doesn't fit JSON deep-merge snapshots; interacts with the planned infra-ZTP split → descoped from R4; needs a product decision (route by model or ask operator).
5. **Tarana:** config ≈ `operator_id` only — confirm replacement is a no-op and descope.
6. **PTP identity field maps per vendor** (which config keys encode static IP/prefix/OSPF params) — R0 mines templates/handlers; unresolved rows go to bench verification.
7. **Kiosk changes (R2, #75):** physical touchscreen walk-through before production (`deploy.sh --allow-branch` bench flow, `docs/BRANCHING.md`).
8. **Snapshot secrets policy sign-off** (product decision): storing customer PSKs on the bench host — retention, access, masking rules (R0 proposes, owner approves).
9. **R7 fleet source:** authoritative system for SSID/keys + PTP IP plans, read-only API access, bench-host connectivity policy.
