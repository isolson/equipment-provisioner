# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Relationship to the vendor-isolation epic (who owns what)

This epic is a **sibling**, not an overlap, of `docs/epic-vendor-isolation-refactor.md`. Clear ownership so we don't build the same thing twice:

| Concern | Owned by | This epic's role |
|---|---|---|
| Collapse ~10 vendor registries → one `VendorSpec` | isolation epic (S2–S6; Phase 1 merged 2026-08) | none |
| Remove the `base.py` MikroTik brand string | isolation epic (S1 — **landed**, PR #122) | add the **gate** that prevents reintroduction (C3) |
| **Registry-consistency test** (`tests/test_vendor_registry.py`) | isolation epic (**S0** — **landed**, PR #84) | **consume** it — promote it to a required check (C5); do **not** rebuild it |
| Architecture standards prose | `AGENTS.md` (exists) | link it from `CONTRIBUTING.md`; do **not** restate it |
| Public-OSS governance files | **this epic** (A1–A2) | — |
| Contribution workflow + templates | **this epic** (B1–B2) | — |
| Wire & hard-block CI (lint/type/py39/isolation/templates) | **this epic** (C1–C5) | — |
