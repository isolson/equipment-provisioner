# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Risks & mitigations

| Risk | Mitigation |
|---|---|
| C1 surfaces a wave of pre-existing lint/type debt | Fix in C1's own PR or a tracked narrow cleanup; never bundle into feature PRs (non-goal #4) |
| C4 can't go green — 6 existing templates carry dead `{{placeholders}}` | C4 explicitly includes remediating them; residual cases use a tracked allowlist that must empty before C5 |
| Isolation refactor moves registries, breaking C3's assumptions | C3 targets stable `base.py`/shared *flow*, not the registries; consistency stays owned by isolation-S0 |
| Promoting required checks before isolation-S0 exists | Resolved — S0 landed (PR #84); C5 promotes the real `tests/test_vendor_registry.py` |
| Hard-block gates frustrate contributors | `CONTRIBUTING.md` pre-PR block reproduces CI exactly, so failures are caught locally first |
| Python 3.10+ syntax slips into unimported code | C2 AST-scans the whole tree, not just executed paths |
| Duplicating the isolation epic's work | Ownership table above; this epic consumes, never rebuilds, S0/S1/`AGENTS.md`/`VendorSpec` |
