# Capture inventory and gaps (2026-09-02)

## Cambium

| File | Model, firmware, role | Class |
| --- | --- | --- |
| `epmp-backup-goodconfig.json` | 4518, 5.11.1, SM | Good. Known-good fixture (record). |
| `ePMP-Backup-F4518_77fe98-*.json` | 4518, 5.10.4 factory | Good. No-config fixture (record). |
| `epmp-backup-BADCONFIG-apBAD.json` | 4518, 5.11.1, AP pattern | Failure witness (record, raw only). |
| `cambium4518.upgraderesetconfig.har` | 4518, 5.10.4 to 5.11.1 | Good. `workflow.har` (record). |
| `ePMP-Backup-tw32a-tw18-*.json` | 4616, 5.11.1, SM | Good. Known-good fixture (record). |
| `ePMP-Backup-F300-25_*.json`, `cambiumf325-reset-config-upgrade.har`, `cambium_169.254.1.1_5.11.1dualbanktestsuccess.har` | Force 300-25, 5.11.1 | Good. Record (role witness). |
| `ePMP-Backup-f4625-sm-*.json` | 4625, 5.11.1, SM | Good SM export. **No record yet.** Second PTP mode field reads 1 here. |
| `ePMP-Backup-2598358-*.json` (2026-09-02) | 5.11.1, SM, 18 dBi, scan mask 19 | Good SM field export, model not in the file (18 dBi = 4518 class). No record. |
| `ePMP-Backup-2351207-*.json`, `1604647-*.txt`, `ePMP-Backup-1686194-*.json` | 5.10.x to 5.11.1, SM | Field SM exports, customer-named. History only. |
| `tw32-tw18-PTPa-*.txt`, `tw32-tw18-PTPb-*.txt`, `tw18-tw17-PTPa-*.txt` | PTP pair (4625 / 4616), 5.11.1 | PTP link profiles for the mode workflow. Not SM evidence. |
| `EAGLES_3`, `SHADY_1`, `Sector_60`, `tw01-ap-000`, `Code/*ap01` | AP exports | AP process evidence, tower-specific. |
| `ePMP-Tech-Support-*.zip` (Feb to Mar) | various | Vendor support bundles. Not evidence. |
| `169.254.1.1_Archive [26-08-24].har` | unknown device | Unclassified capture. Summarize before use. |

Firmware on hand: `ePMP-AC-v5.11.1`, `ePMP-AX-v5.11.1`, `ePMP-AC-v5.12.0`.
