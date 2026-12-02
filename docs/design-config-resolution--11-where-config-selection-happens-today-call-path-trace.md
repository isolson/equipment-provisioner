# Design: Config Resolver Contract + Snapshot Schema

## 1. The resolver seam

### 1.1 Where config selection happens today (call-path trace)

Two entry paths converge on one selection point:

**Auto-provision (device plugged in):**

```
port_manager link/boot-ping detect
  → main.Provisioner (device-detected callback, main.py:342)
  → _run_port_provisioning(port, device_type, ip)          main.py:348
  → _provision_port_device(..., provision_request=None)    main.py:405
```

**Manual / retry (UI):**

```
POST /api/provision  (ProvisionRequest)                    web/api.py:268
  → background task _run_provisioning                      web/api.py:882
  → _provision_port_device(..., provision_request=req)     web/api.py:915
```

**Inside `_provision_port_device` (main.py):**

| Step | Location | What happens |
|---|---|---|
| Evolution Digital side-door | `main.py:438` | passive flow dispatched *before* any config lookup — never reaches the seam (keep) |
| Re-fingerprint | `main.py:527` | `identify_device()` refreshes `fingerprint.model` |
| Model preflight | `main.py:556` | if `handler_class.requires_model_preflight` and no model: read-only `login_and_get_info()` fills `fingerprint.model` — **the resolver runs after this**, so model-specific resolution has the best model string available |
| **THE SEAM** | `main.py:599` | `config_path = store.get_config_template(device_type, fingerprint.model)` — the single static-template lookup this design replaces |
| Feature-flag gate | `main.py:606` | `apply_config_{device_type}` flag can null out `config_path` (stays outside the resolver, unchanged) |
| Tarana settings injection | `main.py:615` | builds an inline `override` dict (`operator_id`) — a known S2 orchestrator leak; unchanged in v1, absorbed later (see §7) |
| Provision call | `main.py:671` | `handler_manager.provision_device(config=override, config_path=..., ...)` |
| Device-override second pass | `main.py:699` | after success, `store.get_device_override(mac)` may trigger a second provision pass with inline config (feature-flagged; unchanged) |

**Inside the engine (`handlers/base.py`):**

- Default order: config phase at `base.py:720-768` (Config → Config Verify → FW2).
- `config_after_all_firmware` order: deferred config at `base.py:898-944`
  (config last, verify reported `UNVERIFIED`).
- **Precedence quirk to preserve:** when both are passed, inline `config` wins and
  `config_path` is ignored (`base.py:727-732` and `916-921`). Today this is how
  Tarana works (inline settings, no template file).

**Inside the handlers (what "apply the config" means per vendor):**

| Vendor | File apply path | Semantics |
|---|---|---|
| Tachyon | `tachyon.py:1281` `apply_config_file` | `.tar` export or full-export-shaped JSON (`is_full_config_export`, `tachyon.py:1025`) → GET the live current-firmware document, deep-merge the export over it, then POST the complete document; partial JSON → the same live-config merge path |
| Cambium | `cambium.py:1280` `apply_config_file` | JSON → `config_import` multipart upload + `applyFinished` poll; `.tar` → LuCI flashops restore; inline dict → `set_param` (small key sets only). All endpoints CONFIRMED in `docs/cambium-config.md` |
| MikroTik | `mikrotik.py:263` `apply_config_file` | SFTP `.rsc` + `/import` over SSH. Inline dict `apply_config` is **rejected by design** (`mikrotik.py:254`) |
| Ubiquiti | `ubiquiti.py:973` `apply_config` | **Wave only** (`_api_style == "wave"`): PUT full config JSON + fail-closed read-back. AirOS: no config apply exists. Feature flag `apply_config_ubiquiti` defaults **False** |
| Tarana | `tarana.py:1293` `apply_config` | `operator_id` → gNMI `/radios/global/config/operator-id`. Nothing else |

Two corrections to the epic's shorthand that this trace surfaced:

1. **"The existing deep-merge machinery" is per-handler, not central.** The only
   template→device deep merge in the tree is `TachyonHandler._deep_merge`.
   Cambium applies device-side (`config_import` with `skipIllegal=1`, which skips
   keys the device cannot set; whether a partial JSON leaves unlisted keys
   untouched is not established in-repo); Wave PUTs a
   config JSON whose merge-vs-replace semantics are not established in-repo;
   MikroTik and Tarana have no JSON merge at all. Layer composition therefore
   cannot be "handled by the existing merge" — the resolver must compose layers
   itself, *before* the handler is invoked (§1.3), using the same algorithm.
2. **Config templates for several vendors do not exist in the repo.** Only
   `configs/templates/{cambium,tachyon}/` exist (plus two root-level MikroTik
   `.rsc` files for the provisioner's own switch). Ubiquiti/Tarana/MikroTik have
   no per-device template today; the live data repo on the host
   (`/var/lib/provisioner/repo/`) is the operative template store.
