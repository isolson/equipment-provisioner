# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Stories

### Phase C — Wired, hard-blocking CI enforcement

Implement each as a separate required check; each is a `scripts/` entrypoint runnable locally.

**C1 — Lint / format / type job · S · risk: low**
**Scope:** CI job running `ruff check .`, `black --check .`, `mypy provisioner` (already declared in `[project.optional-dependencies].dev`, never executed). Fix any pre-existing violations in the same PR (see non-goal #4).
**Acceptance:** job runs on push + PR; fails on any violation; tree is clean.

**C2 — Python 3.9 compatibility gate · M · risk: low**
**Scope:** `scripts/check_py39.py` AST-walks `provisioner/` + `tests/` and fails on `match`/`case`, PEP 604 unions in annotations (`X | Y`), `datetime.UTC`, `str.removeprefix`/`removesuffix`; backed by `compileall`. Set `[tool.ruff] target-version = "py39"` and `[tool.black] target-version = ["py39"]`; align the contradictory `pyproject` classifiers (currently advertise py310–312 against a hard-3.9 runtime).
**Acceptance:** a deliberate `match` in any module (incl. an unimported one) fails the gate locally and in CI.

**C3 — Vendor-isolation gate · M · risk: low**
**Scope:** `scripts/check_vendor_isolation.py` (or pytest) fails if shared modules — `base.py`, `port_manager.py`, `fingerprint.py`'s flow, `config_store.py` — contain vendor brand strings / concrete-handler references in flow logic, beyond the sanctioned surface. **Complements** isolation-epic S1, which landed first (PR #122, 2026-08): `base.py` is already vendor-string-free, so the gate ships with an **empty allowlist** and simply prevents reintroduction.
**Acceptance:** adding `if device_type == "cambium"` to `base.py` fails the gate; the allowlist starts and stays empty.

**C4 — Config-template validation gate (incl. remediating existing placeholders) · M · risk: low-med**
**Prereq finding — the current tree has an explicit mode-template exception.** The six AP/PTP templates under `configs/templates/{cambium,tachyon}/` use `{{ssid}}` and `{{hostname}}`. These templates are consumed by `provisioner/mode_config.py`, which renders the allowlisted variables before application. Standard provisioning templates still must not contain placeholders because deep merge writes their values as-is.
**Scope:**
1. **Keep the six mode templates within the exception.** Validate that their placeholders are allowlisted and rendered by `mode_config.py`; reject placeholders in standard provisioning templates.
2. Keep `scripts/check_templates.py` as the template gate: parse every file under `configs/templates/` by extension (`.json`/`.yaml`/`.rsc`), and reject `{{ }}` syntax outside the AP/PTP mode-template allowlist.
3. If a new mode requires a placeholder, add it to the mode renderer and the allowlist in the same change.
**Acceptance:** the gate is green against the current tree; a newly introduced placeholder in a standard provisioning template fails the gate.

**C5 — Make all checks required on `main` (capstone) · S · risk: low**
**Scope:** after C1–C4 **and** the isolation epic's S0 registry-consistency test are green on `main`, configure branch protection / required status checks so none can merge without every gate passing. This is what turns "configured" into "hard block."
**Dependency:** isolation-epic **S0** (landed — `tests/test_vendor_registry.py`, PR #84). The mode-template placeholder allowlist must remain limited to templates rendered by `mode_config.py`.
**Acceptance:** a PR failing any single gate cannot be merged.

---
