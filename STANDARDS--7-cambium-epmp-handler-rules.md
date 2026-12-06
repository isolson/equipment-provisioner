# Network Provisioner Development Standards

## 7. Cambium ePMP Handler Rules

> **Full API reference**: See `docs/cambium-config.md`

### Do NOT Guess Cambium Endpoints
- Cambium's web API is undocumented and varies by firmware version
- Every endpoint used in `cambium.py` MUST be documented in `docs/cambium-config.md` as CONFIRMED
- If you need a new endpoint, it must be verified on real hardware via browser dev tools first
- Do NOT write code that tries multiple endpoint paths hoping one works

### Config Apply Constraints
- **Full JSON config files** → use `config_import` (multipart upload with `skipIllegal=1`, poll for `applyFinished`)
- **Individual field changes** (SSID, hostname, AP naming) → use `set_param` (form-encoded, immediate)
- **`set_param` does NOT work** for full config dumps (~273+ keys) — returns `success: 0`
- **Do NOT use `set_param` for full config apply. Use `config_import` instead.**
- The device applies config asynchronously after `config_import` — must poll `get_param` with `applyStatusNeeded=true`

### SM vs AP Config
- **SM config** is used during provisioning (subscriber module default config)
- **AP config** (`ap.json`) is ONLY used post-provisioning for AP naming via `apply_ap_naming()`
- Template resolver excludes files starting with `ap` from the default fallback search
- Model aliases map device models to specific SM config templates (e.g., `ePMP 4518` → `f4518-sm-defaultconfig`)

### Config Template Format
- Templates use flat `device_props` key names (e.g., `wirelessInterfaceSSID`)
- The provisioner wraps flat keys into `{"device_props": {...}, "template_props": {"config_id": "0"}}` automatically
- Metadata keys (`_comment`, `_auto_injected_fields`) are stripped before sending
- Non-settable keys (tables, certificates, read-only hardware info) are filtered automatically

### When Modifying cambium.py
1. Read `docs/cambium-config.md` first
2. Check if the endpoint/behavior you need is marked CONFIRMED
3. If UNCONFIRMED, stop — ask the user to capture it from browser dev tools
4. After confirming new behavior, update `docs/cambium-config.md` before writing code
5. Test on real hardware — the provisioner has no Cambium simulator
