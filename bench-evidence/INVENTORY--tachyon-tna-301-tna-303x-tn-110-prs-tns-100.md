# Capture inventory and gaps (2026-09-02)

## Tachyon TNA-301, TNA-303X, tn-110-prs, tns-100

| Export | Role | Schema | Class |
| --- | --- | --- | --- |
| TNA-301 `20260831.105205` | ap | 1.15 | Good AP process capture (tower-specific, not a template). Record exists. |
| TNA-301 earlier (`20260219`, `20260310`, `20260602`, `20260825.*`, `20260831.104517`) | ap | 1.12.x | Pre-migration history. |
| TNA-303X `20260825.132533` | sta | 1.15 | **Good** SM post-migration export, 1 profile. Candidate fixture; no record yet. |
| TNA-303X `20260825.132539`, `20260727.083450` | ap | 1.12.x | AP history; the 303X AP template tar is pre-1.15 shape. Re-check. |
| TNA-303X `20260310`, `20260825.123627` | sta | 1.12.x | Pre-migration history. |
| tn-110-prs `20260325` (ap), `20260825.123311` (sta) | mixed | 1.12.x | Pre-migration history. |
| tns-100 `20260409`, `20260517`, `20260727` | switch | 1.12.x | History. The tracked `tns-100.json` had a community string removed on 2026-09-02. |
| `config-100-66-52-*.tar` (manager 1.3.1) | ap / switch | 1.12.x | Deployed-unit exports. History. |

Tracked templates `TNA-301-302/*` and `TNA-303X/*` are pre-1.15 shape with no
profile list. Re-check against a post-migration export per family.
