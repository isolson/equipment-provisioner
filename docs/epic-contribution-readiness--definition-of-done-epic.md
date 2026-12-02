# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Definition of done (epic)

- A1, A2, B1, B2, C1–C4 merged; CI green on the 3.9 target.
- `CONTRIBUTING.md` routes a contributor to a conformant PR; its traceability table leaves no "Common Mistake" uncovered.
- All gates (C1–C4 + isolation-S0 consistency test) are **required status checks** on `main` (C5).
- Public-OSS governance complete (`LICENSE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, clean `pyproject` metadata); GitHub Community Standards fully satisfied.
- A coding agent can follow `CONTRIBUTING.md` + `AGENTS.md` to add a trivial model or pin a config and pass every gate **without human correction** — the real test that the conventions are now machine-enforced.

---
