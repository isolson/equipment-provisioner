# Design: Config Resolver Contract + Snapshot Schema

## 6. Per-vendor identity-field mapping

Everything below is mined from handlers, templates, and confirmed API docs in
this repo. **Empty/unknown cells are not guessed** — they appear in §6.7.
"Config path" means the key path inside the vendor's native config document.


### 6.1 Cambium (ePMP) — flat `device_props` keys

[Read this topic](design-config-resolution--61-cambium-epmp-flat-deviceprops-keys.md).

### 6.2 Tachyon TNA — nested JSON export

[Read this topic](design-config-resolution--62-tachyon-tna-nested-json-export.md).

### 6.3 Ubiquiti — Wave vs AirOS (`_api_style`)

[Read this topic](design-config-resolution--63-ubiquiti-wave-vs-airos-apistyle.md).

### 6.4 Tarana

Config surface is exactly `operator_id` → gNMI
`/radios/global/config/operator-id` (`tarana.py:1293`). No SSID/PSK/IP identity
exists in the provisioner's view. Expected outcome: replacement is a no-op and
Tarana is descoped from R5/R6 — needs one bench/product confirmation (H9).
`supports_config_overlays` stays `False`.


### 6.5 MikroTik

`.rsc` imperative scripts over SSH; inline dict apply rejected by design; JSON
deep-merge/snapshot model does not fit; `/export hide-sensitive` strips secrets.
Descoped from R4+ per epic follow-up #4; the route-by-model-vs-ask-operator
question for the infra-ZTP split is a product decision (D7). The *role* concept
itself (R1) may still apply to MikroTik later by selecting between `.rsc`
templates — single-file selection, no composition — explicitly out of v1 scope.


### 6.6 Evolution Digital

Passive flow, no login, no config — dispatched before the seam (`main.py:438`).
Out of scope by construction; the resolver is never invoked for it.


### 6.7 Hardware follow-ups (do NOT implement from this table — verify first)

[Read this topic](design-config-resolution--67-hardware-follow-ups-do-not-implement-from-this-table-verify-first.md).
