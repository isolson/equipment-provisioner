# Epic: Config Resolution & Provisioning Profiles

## R0 design corrections (2026-08-21 — PR #123 reviewed & verified against code)

The R0 design (`docs/design-config-resolution.md`, PR #123) contradicted four assumptions in this epic; all were **confirmed by adversarial review** with file:line evidence:

1. **No shared deep-merge exists** — only `TachyonHandler._deep_merge`; the resolver composes layers itself and materializes one job-scoped config file (also because `provision()` silently ignores `config_path` when inline `config` is present, `base.py:726-732`).
2. **Tachyon replacement is snapshot-as-base** (raw export replaces the template), not a field overlay — full-export semantics.
3. **Zero OSPF-shaped fields exist in the repo** — PTP "DHCP vs OSPF" identity mapping is entirely bench territory (H7); the schema only reserves `routing.{mode, area}`.
4. **Ubiquiti replacement is double-gated** — AirOS has no config-apply path at all; Wave apply defaults off (`apply_config_ubiquiti: False`).

R0 also defines hardware follow-ups H1–H10 and open decisions D1–D9 (see the doc); stories must defer to those instead of re-deciding.
