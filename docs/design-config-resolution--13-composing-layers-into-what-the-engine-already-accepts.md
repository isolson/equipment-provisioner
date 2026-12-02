# Design: Config Resolver Contract + Snapshot Schema

## 1. The resolver seam

### 1.3 Composing layers into what the engine already accepts

Handlers and `provision()` do not change, so multi-layer output must collapse to
the existing `(config, config_path)` interface:

- **Fast path (no overlays):** one file-backed base layer → pass the `Path`
  through as `config_path`, exactly the string produced today. No file is read,
  parsed, or re-serialized — byte identity is structural, not best-effort.
- **Composed path (overlays present):** the resolver loads the base via the
  existing `provisioner/config_templates.load_config_template()` (which already
  handles `.tar` exports and **rejects `{{placeholders}}`** — that guard now
  covers overlays too), folds the overlay layers in order with a shared
  vendor-neutral merge (§2.2), and materializes the result as a job-scoped JSON
  artifact under the data dir (proposed: `/var/lib/provisioner/run/resolved/`,
  mode `0600`, deleted after the job). That artifact path is handed to the
  handler as `config_path`. From the handler's point of view nothing changed: it
  receives one config file, same as today.
- **Non-JSON bases (`.rsc`):** composition is impossible; `supports_config_overlays`
  stays `False` for MikroTik (also descoped by the epic, follow-up #4).

Why materialize a file instead of passing an inline dict: inline `config`
suppresses `config_path` in `provision()` and, for Cambium, routes to `set_param`
(small-key-set apply) instead of `config_import` (full apply) — silently changing
apply semantics. Materializing keeps every vendor on its current file-apply path.
One assumption made explicit rather than inherited: for Cambium this holds only
when interface binding is active — without `self.interface`,
`apply_config_file` json-loads and falls through to `apply_config` → `set_param`
(`cambium.py:1293-1299`). The provisioner always binds a VLAN interface in
practice (STANDARDS.md §1); the resolver contract assumes it.
Note for R1: the composed artifact for a Tachyon `.tar` base is a *JSON* file.
The full-export key-set heuristic (`is_full_config_export`) still identifies it
as a non-composable base; the Tachyon handler then completes it from the live
API schema before the device POST.

---
