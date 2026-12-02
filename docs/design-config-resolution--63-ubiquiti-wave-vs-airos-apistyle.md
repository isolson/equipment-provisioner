# Design: Config Resolver Contract + Snapshot Schema

## 6. Per-vendor identity-field mapping

### 6.3 Ubiquiti — Wave vs AirOS (`_api_style`)

| Identity field | Wave config path | AirOS |
|---|---|---|
| hostname | `system.hostname` | **no config-apply path exists at all** (`ubiquiti.py:979` warns and returns False); whole column → H8 |
| SSID | `wireless.interfaces[0].ssid` | → H8 |
| PSK (secret) | **not in repo** | → H8 |
| mgmt IP / routing | **not in repo** | → H8 |
| management VLAN | `network.interfaces.data.mgmtVLAN`; Wave Nano standard target is VLAN 12, but the transition and reconnect are not verified | → H8 |
| apply semantics | PUT full config + fail-closed read-back; whether PUT merges or replaces is **not established in-repo** | → H8 |
| capture | Wave GET configuration exists (verify path) | → H8 for AirOS |

Also: `apply_config_ubiquiti` defaults `False` — Ubiquiti config apply is off in
production today, so every Ubiquiti row is bench-gated twice (endpoint + flag).
Wave-Nano is the epic's named edge case (follow-up #3).
