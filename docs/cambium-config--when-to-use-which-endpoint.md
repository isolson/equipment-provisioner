# Cambium ePMP Config API Reference

## When to Use Which Endpoint

Every row below traces to a capture summary under `bench-evidence/cambium/`
(`capture-summary.md`, `reset-capture-summary.md`, `upgrade-capture-summary.md`).
Read the summary before changing a row. The raw HAR stays on the bench host.


| Scenario | Endpoint | Notes |
|---|---|---|
| Firmware upload, running 5.11 or newer | `upload_sw_image_local` then `upgrade_sw_image_local` (`type=device`) then poll `get_upgrade_status` | Force 300-25 captures at 5.11.1 |
| Firmware upload, running older than 5.11 | `local_upload_image` then poll `get_upload_status` | ePMP 4518 workflow HAR at 5.10.4; `upload_sw_image_local` answered 404 |
| Factory reset | `reset_to_def` (`mask=1`) then `reboot` | ePMP 4518 and Force 300-25 HARs |
| Apply full JSON config file | `config_import` | Multipart upload, skipIllegal=1, poll for applyFinished |
| Apply full TAR backup archive | `config_import` | Same endpoint, same flow |
| Change a few fields (SSID, hostname) | `set_param` | Form-encoded, immediate, no polling needed |
| Read current config | `get_param` | act=config_regular for full config, act=status for polling |
| Post-provisioning AP naming | `set_param` | Only 3 keys: SSID, snmpName, deviceName |
| Restore SM after AP or PTP | `config_import` | Apply the standard SM profile, verify it, then clear local PTP state |

---
