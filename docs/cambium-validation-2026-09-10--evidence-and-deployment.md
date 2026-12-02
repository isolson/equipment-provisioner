# Cambium bench validation — 2026-09-10

## Evidence and deployment

Private host records:

- `/var/lib/provisioner/bench-evidence/cambium/4518/live-2026-09-10/`
- `/var/lib/provisioner/bench-evidence/cambium/Force-300-25/live-2026-09-10/`
- `/var/lib/provisioner/bench-evidence/cambium/secret-correction-2026-09-10/`

They contain raw readbacks/responses, template/config snapshots, code backups,
and deployment hashes. Runtime config now includes the separate RW secret and
is root-owned with mode 0600. The original review source was kept in ignored `.context/` while the checkout
lagged the host. It is now integrated into tracked source; see the
[reconciliation record](RECONCILIATION_2026-09-10.md).

The account endpoint revision passed 56 focused tests and 913 full-suite tests,
with four skips and the same pre-existing Cambium API expectation failure.
The forwarding revision passes 57 focused tests and 914 full-suite tests,
with four skips and the same pre-existing failure.
