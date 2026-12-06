# Config instructions

Standard provisioning templates deep-merge into live config as-is through `provisioner/config_merge.py`; they do not support `{{variable}}` substitution. AP and PTP mode templates are the exception: `provisioner/mode_config.py` renders allowlisted variables. Do not use placeholders in standard templates or unrelated docs.

Registered model families take precedence; legacy aliases are in `config_store.py` `CONFIG_MODEL_ALIASES`. Resolve templates through `provisioner/config_resolver.py`. It can compose `configs/templates/{vendor}/roles/{role}/` overlays. Role overlays must not contain identity fields. See `docs/HANDLER_DEVELOPMENT.md` → “Site-Role Config Overlays”.

Handlers classify full exports with `is_full_config_export()`. Tachyon exports stay non-composable resolver inputs. Current 30x firmware needs a complete current-schema document at POST, so `TachyonHandler` completes the export from live config before applying values. Keep this behavior vendor-specific. `main.py` uses the resolver. Without a role, resolution is byte-identical. Role composition requires `supports_config_overlays`, disabled fleet-wide until bench verification.

Required model network settings belong in the sanitized model baseline and workflow checks. Keep customer, tower, IP, and credential values out of the baseline.

`scripts/check_templates.py` enforces field ownership. Each handler has one `FIELD_OWNERSHIP` table; templates cannot carry secrets, device defaults, site identity, or unclassified fields. Values must trace to `values` paths in committed fixtures. See `provisioner/AGENTS.md` for ownership and evidence rules.
