# Uploaded evidence intake — 2026-09-09

## Reviewed observations

Review used parsed HAR metadata, allowlisted API operations and selected config
fields. It did not publish request/response bodies, headers, identities, or
credentials. HAR status 0 means no HTTP response was recorded; it does not
establish either successful application or a device-side rejection. HTTP 200
alone does not establish semantic success, persistence, DHCP, or reachability.

The three checked 1.15 fields are `system.latitude`,
`services.snmp_traps.port`, and `services.snmp.v3.ro.encryption_mode`.
Presence establishes a schema observation, not the running firmware version.
Exact Tachyon firmware revisions should be reconciled with the existing
manifests and device status before final record classification.

| Uploaded file | Observation |
| --- | --- |
| `303L-resetconfigprovision1.15.har` | 134 requests; reset and four config POSTs returned HTTP 200. Entry 108 config readback exactly matches the 15:44:32 backup. |
| `cambium4616.upgraderesetconfig.har` | 247 requests; firmware 5.11.0 and 5.11.1 reported. Upgrade, polling, reboot, and two exports observed. Reset/config import not established by this review. |
| `cambium4518.upgraderesetconfig.har` | 375 requests; firmware 5.10.4 and 5.11.1 reported. Upgrade, polling, reset, reboot, and config import observed with HTTP 200. |
| `cambiumf325-reset-config-upgrade.har` | 245 requests; firmware 5.11.1 and 5.12.0 reported. Reset/export/upgrade observed; config import has HAR status 0, not a confirmed successful response. |
| `ubiquti-login-setup-upgrade-mgmtvlan.har` | 392 requests; model reports Wave Nano. Both observed mgmtVLAN values are null. VLAN 12 transition remains unproven. |
| `tachyon-301l-downgrade-upgrade-config.har` | 262 requests; device identifies as TNA-301 despite filename. Two firmware PUTs, two update POSTs, and two config POSTs returned HTTP 200. AP process evidence. |
| `tachyon-303l-downgrade-upgrade-config.har` | 213 requests; two firmware PUTs, two update POSTs, and two config POSTs returned HTTP 200. Readbacks show zero then four station profiles. |
| `20260902.155827.TNA-303L-65.tar` | Four station profiles, VLAN 12 present; management flags and three checked 1.15 fields absent. Legacy-shaped export; do not select it merely because it is newest. |
| `20260902.154432.TNA-303L-65.tar` | Zero station profiles, no VLAN 12 value. Management flags and checked 1.15 fields present. Exact match to reset HAR entry 108; supports baseline provenance. |
| `20260902.152619.TNA-303L-65.tar` | Four station profiles, VLAN 12 and management flags present; checked 1.15 fields present. Previously indexed known-good candidate, not independently hardware-validated here. |
| `20260901.150330.TNA-303L-65.tar` | Zero station profiles despite VLAN 12 and management flags being present. Re-check before using as an SM reference. |
| `20260831.152235.TNA-303L-65.tar` | Four station profiles, VLAN 12, management flags, and checked 1.15 fields present. Historical post-migration reference. |
| `20260831.105205.TNA-301.tar` | AP role, four profiles, VLAN 12 and management flags present; checked 1.15 fields present. AP process evidence, not an SM default. |
| `20260831.104517.TNA-301.tar` | AP role, four profiles, VLAN 12 present; management flags and checked 1.15 fields absent. Legacy-shaped reference. |
