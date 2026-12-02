# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Success criteria

1. A first-time contributor produces a conformant PR using only `CONTRIBUTING.md` + links.
2. Every `CLAUDE.md` "Common Mistake" maps to a recipe section **or** a CI gate (traceability table in `CONTRIBUTING.md`).
3. All conformance gates are **required status checks** on `main` — a PR failing any one cannot merge.
4. Public-OSS governance complete: `LICENSE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, accurate `pyproject` metadata.
5. CI runs `ruff` + `black --check` + `mypy` + the py3.9 guard + the isolation guard + the template guard, all green on the 3.9 target.
