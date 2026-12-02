# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Problem (recap)

The repo has strong architecture documentation but still needs a complete contribution process and enforcement for all architecture rules:

- **Process gap.** No `CONTRIBUTING.md`, no PR template, no issue templates, no `CODEOWNERS`, no `SECURITY.md` / `CODE_OF_CONDUCT.md` / `LICENSE` file — despite being public and declaring MIT in `pyproject.toml` (which still ships placeholder `authors = "Your Name" / "you@example.com"`).
- **Enforcement gap.** The checks workflow runs the documentation, Python 3.9, and template gates. The test workflow runs `pytest`. `ruff`, `black`, and `mypy` are configured in `pyproject.toml` but are not yet required. Vendor isolation and registry consistency also remain prose or planned checks. The rules need complete hard-blocking enforcement.
- **Agent-hostile by omission.** Agents thrive on fast machine feedback. Today a wrong assumption surfaces only in human review, which is slow and inconsistent.

This epic closes the *process* and *enforcement* gaps. The *pluggability* gap (collapsing the ~10 vendor registries) is a separate, already-scoped effort — see below.
