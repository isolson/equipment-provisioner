# Source and bench reconciliation — 2026-09-10

## Operational boundaries

This source reconciliation is not a hardware deployment. The bench continues
running its previously tested scoped patches. Runtime credentials remain in
`/etc/provisioner/config.yaml`; runtime templates remain in
`/var/lib/provisioner/repo/configs/templates`. No device credentials, raw HARs,
raw device exports, databases or private host configuration were imported into
tracked source. The host-only `restart-kiosk.sh` was retained privately as an
operational artifact rather than installed as a new repository entry point.

A later promotion must deploy the tested reconciled revision, explicitly sync
reviewed runtime templates, and run the host/kiosk smoke checklist. Record the
exact clean commit and any scoped patch hashes; do not treat the host's `.git`
directory as deployment provenance. See [the branching contract](BRANCHING.md).
