# Design: Config Resolver Contract + Snapshot Schema

## 6. Per-vendor identity-field mapping

### 6.7 Hardware follow-ups (do NOT implement from this table — verify first)

| # | Vendor | Question the repo cannot answer | Blocks | Owner |
|---|---|---|---|---|
| H1 | Cambium | Which captured `device_props` keys are safe to write back on a *different* unit (config_import of a captured config vs factory template)? Any per-unit keys beyond the known read-only lists? | R4, R5 | bench (per `docs/cambium-config.md` standing rule) |
| H2 | Tachyon | Snapshot-as-base for replacement: does a full export from unit A apply cleanly to unit B (same model / sibling model)? Any MAC/serial-bound fields to strip? Overlay-onto-export composition validity | R5, R6 | bench (epic follow-up #2) |
| H3 | Tachyon | Exact PSK/passphrase key path under `vaps[]` / `sta_profiles` (and `security_mode` vocabulary) | R4, R5 | bench |
| H4 | Cambium | Static-IP field set (address/mask/gateway keys) and whether IP mode is settable via `config_import` even though `set_param` treats `networkInterfaceIPMethod` as read-only. The only in-repo candidates are in the dead, never-called `set_management_ip` helper (`cambium.py:2818-2836`, nested `network.management.*` shape that does not match the flat `device_props` apply path) — dismissed as evidence, cited so later implementers know it was considered | R6 | bench |
| H5 | Tachyon | Static-mode `network.zones.wan` field set (address/prefix/gateway) — repo only shows `"mode": "dhcp"` | R6 | bench |
| H6 | Cambium + Tachyon | PTP radio-role values remain in protected family profiles; the handler contract now requires those settings and the registry records certified family pairings | R6 | bench profile + hardware outcome |
| H7 | all PTP vendors | OSPF parameter shape — **zero** OSPF-shaped fields exist anywhere in the repo; `identity.routing` beyond `{mode, area}` is reserved, not designed | R6 | bench + product (confirm OSPF is actually in scope per vendor) |
| H8 | Ubiquiti | Wave PUT merge-vs-replace semantics; Wave PSK/mgmt-IP paths; capture + apply on **AirOS** (no apply path exists today); Wave-Nano pass. The Wave-Nano capture confirms `network.interfaces.data.mgmtVLAN`, but leaves it `null`; VLAN-12 transition and reconnect are still unverified | R4, R5, R6 | bench (epic follow-up #3) |
| H9 | Tarana | Confirm replacement is a no-op (`operator_id` only) → formally descope | R5 | bench + product (epic follow-up #5) |
| H10 | Tachyon | TNS switches use `config_after_all_firmware` (device leaves the provisioning network after config) — confirm capture-before-config ordering suffices for switch snapshots | R4 | bench |

---
