# Design: Config Resolver Contract + Snapshot Schema

## 3. Snapshot schema

### 3.2 Document schema

All identity fields are optional (`null` when unknown/not applicable) because
capture coverage grows vendor-by-vendor; `schema_version`, `id`, `vendor`,
`model`, `captured_at`, and `source` are required (the store synthesizes `id`
on write if the capturing handler did not). Example (all values fake; `psk` shown
only because this example *is* the at-rest file in the protected data dir —
every API/UI/log surface redacts it per §3.3/§4):

```json
{
  "schema_version": 1,
  "id": "tachyon-SN0000000-20260821T140322Z",
  "vendor": "tachyon",
  "model": "TNA-303L-65",
  "serial_number": "SN0000000",
  "mac_address": "AA:BB:CC:00:11:22",
  "hostname": "tw05-north",
  "firmware_at_capture": "1.12.3",
  "captured_at": "2026-08-21T14:03:22Z",
  "source": "bench-capture",
  "identity": {
    "wireless": {
      "ssid": "NORTH",
      "psk": "fake-example-psk-not-real",
      "security_mode": null
    },
    "mgmt_ip": {
      "mode": "dhcp",
      "address": null,
      "prefix": null,
      "gateway": null,
      "vlan": 12
    },
    "routing": {
      "mode": "none",
      "area": null
    },
    "ptp_role": "none",
    "ptp_link_id": null
  },
  "raw": {
    "format": "tachyon-export-json",
    "encoding": "json",
    "content": { "...": "full vendor-native export, verbatim" }
  }
}
```

Field notes:

- `id` — filesystem-safe, unique: `{vendor}-{serial|mac}-{UTC timestamp}`.
  Exact key layout of the store is R3's decision; the `id` contract (unique,
  opaque to the resolver, safe in logs) is fixed here.
- `captured_at` — UTC ISO-8601 with `Z`. Python 3.9:
  `datetime.now(timezone.utc)` (no `datetime.UTC`).
- `source` — `"bench-capture"` or `"import"` (R7 fleet import).
- `identity.wireless` — AP/SM service identity. `security_mode` is a
  vendor-normalized hint (e.g. `"wpa2-psk"`); allowed values fixed in R4 per
  vendor as bench confirms them.
- `identity.mgmt_ip` — `mode` is `"dhcp"` or `"static"`; `address`/`prefix`/
  `gateway` required when `static`. `vlan` (optional int) covers the management
  VLAN, which the repo shows is part of link identity for Tachyon
  (`network.zones.wan.management.vlan`).
- `identity.routing` — `mode` is `"none"` or `"ospf"`; `area` plus any further
  OSPF params are **deliberately not enumerated** here: the repo contains zero
  OSPF-shaped fields for any vendor (verified: no match for `ospf` anywhere in
  `provisioner/`, `configs/`, `docs/`), so the sub-schema beyond
  `{mode, area}` is a hardware follow-up (§6.7 row H7). Reserved, not guessed.
- `identity.ptp_role` — `"a"`, `"b"`, or `"none"`; `ptp_link_id` uses the
  existing canonical form from `mode_config.make_ptp_link_id` (`"tw05-tw12"`).
- `raw` — the vendor-native export, verbatim. `format` is a handler-provided
  string (e.g. `tachyon-export-json`, `cambium-device-props`,
  `wave-config-json`); `encoding` is `"json"` or `"base64"` (binary exports,
  e.g. a `.tar`). `raw` is the authoritative payload for snapshot-as-base
  replacement (§2.4); `identity` is the normalized view for UI display and
  overlay generation.
