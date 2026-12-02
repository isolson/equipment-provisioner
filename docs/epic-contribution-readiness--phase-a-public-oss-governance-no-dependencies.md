# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Stories

### Phase A — Public-OSS governance (no dependencies)

**A1 — LICENSE + package metadata cleanup · S · risk: none**
**Scope:** add top-level `LICENSE` (MIT, matching `pyproject`/README); replace `pyproject.toml` placeholder `authors`; verify project URLs.
**Acceptance:** `LICENSE` present; no `you@example.com`/`Your Name` strings remain; GitHub "Community Standards" shows License satisfied.

**A2 — SECURITY.md + CODE_OF_CONDUCT.md · S · risk: none**
**Scope:** `SECURITY.md` (private disclosure path; no creds/firmware/secrets in PRs — point to `/var/lib/provisioner/secrets/` per `STANDARDS.md`); `CODE_OF_CONDUCT.md` (Contributor Covenant).
**Acceptance:** both at repo root; linked from `CONTRIBUTING.md` (B1); Community Standards satisfied.
