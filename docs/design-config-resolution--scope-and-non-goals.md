# Design: Config Resolver Contract + Snapshot Schema

## Scope and non-goals

The resolver answers one question — *"which ordered config layers apply to this
device for this job?"* — upstream of the provisioning engine. It replaces exactly
one call site (`main.py:599`). It does not change:

- `BaseHandler.provision()` or any handler `apply_config` / `apply_config_file`
- `ConfigStore.get_config_template()` family and legacy lookup behavior,
  `CONFIG_MODEL_ALIASES`, or the class-level handler traits that gate them
- the `apply_config_{vendor}` feature-flag gate in `main.py`
- mode templates (`mode_config.py`) and their `{{placeholder}}` rendering — still
  the **only** sanctioned placeholder path
- the Tarana inline-settings injection and the MAC-based device-override second
  pass (both noted below as future layer candidates, untouched in this epic's v1)

---
