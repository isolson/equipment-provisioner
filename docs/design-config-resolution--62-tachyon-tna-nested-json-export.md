# Design: Config Resolver Contract + Snapshot Schema

## 6. Per-vendor identity-field mapping

### 6.2 Tachyon TNA — nested JSON export

The current support scope covers TNA-301, TNA-302, TNA-303X, and TNA-303L.
TNA-305X, TNA-305A, and TNS-100 require separate bench evidence.

| Identity field | Config path | Evidence |
|---|---|---|
| hostname | `system.hostname`, `system.name` (set together) | `INJECT_FIELDS`, templates |
| SSID (AP-side vap) | `wireless.radios.wlan0.vaps[0].ssid` | `INJECT_FIELDS`, `tachyon.py:1048` |
| SSID (station profiles) | `wireless.radios.wlan0.vaps[0].sta_profiles.profiles[].ssid` | `tachyon.py:1154` |
| PSK (secret) | exact key **not in repo** (sensitive-path filter matches `*password*`/`*passphrase*`, implying such keys exist under `vaps`/profiles, but the concrete path is unverified) | → H3 |
| user passwords (secret; often pre-hashed `$1$`/`$6$`) | `system.users[].password` | `tachyon.py:233-269` |
| mgmt IP mode | `network.zones.wan.mode` (`"dhcp"` seen in `tns-100.json`) | template |
| static address/prefix/gateway keys | **not in repo** (no static-mode example) | → H5 |
| mgmt VLAN | `network.zones.wan.management.vlan` (+ `vlans[]` list) | `tns-100.json`; note open PR #110 (`mgmt_vlan_enabled` synthesis bug) touches this area |
| routing | `network.routes[]` exists (empty in template); OSPF absent | → H7 |
| full-export detection | key sets `{ethernet,network,version}` / `{network,wireless,system,version}` | `tachyon.py:1025` |
| capture | `GET` config API (`backup_config`, `_get_config_curl`) | exists today |
