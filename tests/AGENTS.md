# Test and evidence instructions

There is no hardware simulator for most vendors. Pure registry enumeration is unit-testable and must be covered. Detection and handler changes carry real risk; use `test_fingerprint.py`, `test_mikrotik_*detection*`, `test_handler_properties.py`, and `test_provision_flow.py` and assert identical outcomes. Keep `test_vendor_registry.py` and `test_vendor_golden.py` green; they guard derived views, imports, add/remove behavior, and ordering.

For hardware API, firmware, config, and verification changes, follow `docs/BENCH_EVIDENCE.md`. Check exact model and firmware evidence before inferring endpoints or payloads. Commit only redacted structure fixtures and confirmed facts. Read capture summaries beside HAR files. Keep raw HAR files and backups out of git.

Read `docs/EVIDENCE_HANDOFF.md`, `docs/BENCH_EVIDENCE.md`, `docs/EVIDENCE_CONTRIBUTING.md`, and `bench-evidence/INVENTORY.md` before evidence work.
