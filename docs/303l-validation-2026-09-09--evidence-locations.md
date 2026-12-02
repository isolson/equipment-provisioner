# TNA-303L-65 bench validation — 2026-09-09

## Evidence locations

Private live diagnostics and the isolated test checkout are on the host at:

```text
/var/lib/provisioner/bench-evidence/tachyon/TNA-303L-65/live-2026-09-09/
```

All 14 uploaded files are now also archived on the host at
`/var/lib/provisioner/bench-evidence/intake-2026-09-09/`; every file matches
the SHA-256 recorded in [the intake report](evidence-intake-2026-09-09.md).
The original uploads and private local staging copies are retained.

The live record contains numbered before/after backups and service logs for
each factory attempt. `factory-3-review-summary.json` contains the final
non-secret checks. The tested source and tests are retained in `test-checkout/`;
each deployment has a separate backup directory and hash manifest. A local
review copy is in `.context/303l-candidate/` with `.context/303l-recovery.patch`.
The patch targets the original deployed snapshot, not this older local checkout.
