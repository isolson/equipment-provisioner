# Design: Config Resolver Contract + Snapshot Schema

## 3. Snapshot schema

### 3.3 Field-level redaction map

Fixed by the schema (vendor-neutral — no per-vendor secret lists needed at this
level):

| Path | Class | List/get API responses | UI | Logs |
|---|---|---|---|---|
| `identity.wireless.psk` | **secret** | omitted; replaced by `psk_present: true/false` (+ length) | masked (`••• · 24 chars`) | never |
| `raw.content` | **secret-bearing (whole blob)** | omitted from list *and* get responses; readable only server-side at apply time | never rendered | never |
| `identity.wireless.ssid` | public | yes | yes | yes |
| `identity.mgmt_ip.*`, `identity.routing.*`, `identity.ptp_*` | public | yes | yes | yes |
| **any `identity.*` field not explicitly listed above** | **secret until classified** | omitted | masked | never |
| document metadata (`id`, `vendor`, `model`, `serial_number`, `mac_address`, `hostname`, `firmware_at_capture`, `captured_at`, `source`) | public | yes | yes | yes |

The identity block is **default-secret**: a new identity field added by an R4
vendor capture is redacted everywhere until a schema revision explicitly
classifies it public. Capture coverage grows vendor-by-vendor, and default-open
would silently expose each new field; this row settles that argument once
instead of in every R4 vendor review.

Rationale for whole-blob treatment of `raw`: vendor exports carry admin password
hashes, SNMP communities, RADIUS material, and keys in vendor-specific places
that cannot be reliably enumerated across firmware versions. The precedent is
`TachyonHandler._is_sensitive_path` (`password`, `passphrase`, `private_key`,
`public_key`, `community`) — useful for *diff display* later, but redaction
correctness must not depend on per-vendor completeness. Device **admin
passwords are excluded from `identity` by policy** — they are credential-store
material (`data/credentials.json` flow), not snapshot material.
