# Cambium ePMP Config API Reference

## Confirmation Log

| Date | Endpoint | How confirmed | Firmware |
|---|---|---|---|
| 2026-01-28 | `config_import` (JSON) | HAR capture from browser | 5.10.4 |
| 2026-01-28 | `get_param` (status poll) | HAR capture from browser | 5.10.4 |
| 2026-01-28 | `get_param` (config_regular) | HAR capture from browser | 5.10.4 |
| 2026-01-27 | `set_param` (small key set) | Provisioner logs | 5.10.4 |
| 2026-01-27 | Login (`/cgi-bin/luci`) | Provisioner logs | 5.10.4 |
| 2026-05-28 | `upload_sw_image_local` + `upgrade_sw_image_local` + `get_upgrade_status` (FW2 alt-bank flash) | HAR capture from browser, Force 300-25 | 5.11.1 |
| 2026-08-24 | `upload_sw_image_local` + `upgrade_sw_image_local` + `get_upgrade_status` (both passes) | Successful HAR capture, ePMP AX SKU 53560 | 5.11.0 |

---
