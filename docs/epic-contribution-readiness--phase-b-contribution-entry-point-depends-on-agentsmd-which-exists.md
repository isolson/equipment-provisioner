# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Stories

### Phase B — Contribution entry point (depends on `AGENTS.md`, which exists)

**B1 — CONTRIBUTING.md (keystone) · M · risk: none**
**Scope:** the single entry point. Contains:
- PR workflow (branch from `main`, one logical change/PR, link the issue, commit/PR style matching history).
- **"Run before you open a PR"** block, identical to the current CI gates: `python scripts/check_docs.py` · `python scripts/check_py39.py` · `python scripts/check_templates.py` · `pytest`. Add `ruff`, `black`, and `mypy` when C1 lands.
- **Four contribution recipes**, each a thin checklist that **links** the authoritative "Adding New Vendors or Hardware" checklist in `CLAUDE.md` (**15 numbered sites today**, several now derive-automatically no-ops after isolation Phase 1 — `docs/HANDLER_DEVELOPMENT.md` has the conceptual walkthrough) and never restates it. The count shrinks to a single `VendorSpec` edit once the isolation epic lands:
  1. **Add functionality** — handler-property pattern; no vendor branching in shared code; tests required.
  2. **Add a vendor** — the full checklist, calling out the **S1 boot-crash** sites (`handler_manager.py`, `handlers/__init__.py`, `firmware_sources/__init__.py`, `firmware_checker.py` `SOURCE_MAP`; the former `config.py`↔`main.py` credentials pair was resolved by isolation Story 3 / PR #127) and the **S2 silent-break** sites (fingerprint signature, `vendor_ips.py` IP entry, firmware pattern, `setup_tools.py` readiness/hint/mode dicts, the UI vendor map — the CLI/API device-type lists derive from `HANDLER_MAP` since Story 2 / PR #125) + `grep -rin <vendor> provisioner/ configs/` + hardware-verification report.
  3. **Add a model to an existing vendor** — model-conditional properties, firmware patterns, template, alias.
  4. **Pin a config to a specific model** — `configs/templates/{vendor}/{model}.json` + `CONFIG_MODEL_ALIASES`, deep-merge semantics, **no `{{placeholders}}`**, and the repo-dir deploy note.
- **Test bar policy** (pure-logic ⇒ tests via `SpyHandler`/HTTP-stub; hardware ⇒ verification report).
- **Traceability table:** each `CLAUDE.md` "Common Mistake" → the recipe section or CI gate (C1–C4 / isolation-S0) that covers it.
- Links `AGENTS.md` (standards), `SECURITY.md`, `CODE_OF_CONDUCT.md`.
**Acceptance:** all links resolve; the pre-PR block matches the CI job list 1:1; the traceability table has no uncovered mistake.

**B2 — PR template + issue forms + CODEOWNERS · S · risk: none**
**Scope:** `.github/pull_request_template.md` (change-type checkboxes, pre-PR checklist, **Hardware Verification** section for vendor/model PRs); `.github/ISSUE_TEMPLATE/*.yml` issue **forms** for the four scenarios (New Vendor, New Model, Pin Config, Feature/Bug) — structured so agent submissions are parseable; `CODEOWNERS` routing `provisioner/handlers/*` and shared modules (`base.py`, `fingerprint.py`, `port_manager.py`, `config_store.py`) to the maintainer.
**Acceptance:** opening a PR/issue shows the templates; CODEOWNERS auto-requests review.
