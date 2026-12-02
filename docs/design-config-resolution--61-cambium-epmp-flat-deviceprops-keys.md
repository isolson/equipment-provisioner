# Design: Config Resolver Contract + Snapshot Schema

## 6. Per-vendor identity-field mapping

### 6.1 Cambium (ePMP) — flat `device_props` keys

| Identity field | Config path | Evidence |
|---|---|---|
| hostname | `snmpSystemName` **and** `systemConfigDeviceName` (set together) | `mode_config.INJECT_FIELDS`, `cambium.py:2949` |
| SSID | `wirelessInterfaceSSID` | templates, `cambium.py:1501`, `docs/cambium-config.md` |
| PSK (secret) | `wirelessInterfaceEncryptionKey` | `cambium.py:439`, `cambium.py:1502` |
| admin password (secret; excluded from snapshots) | `admin_password` | `cambium.py:437` |
| mgmt IP mode | `networkInterfaceIPMethod` — present in read-back but listed read-only for `set_param` ("DHCP-assigned, not settable directly", `cambium.py:1497`) | read side usable for capture; write side → H4 |
| static IP / prefix / gateway | no *verified* keys. The only candidates in-repo are in `CambiumHandler.set_management_ip` (`cambium.py:2818-2836`), which builds nested `network.management.{ipMode,ip,netmask,gateway}` — **dead code** (zero call sites) whose nested shape does not match the flat `device_props` model the current apply path uses | → H4 |
| routing / OSPF | **not in repo** | → H7 |
| PTP master/slave mode keys | **not in repo** (mode templates set SSID/hostname only) | → H6 |
| capture (read-back) | `get_param act=config_regular` → full `device_props` | CONFIRMED, `docs/cambium-config.md` |
| apply | full: `config_import`; small sets: `set_param` | CONFIRMED; per STANDARDS.md §7, **any new endpoint must be hardware-confirmed first** |
