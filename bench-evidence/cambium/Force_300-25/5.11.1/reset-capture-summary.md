# Capture summary: Force 300-25: config export, factory reset, first-boot, config import, upgrade to 5.12.0 (2026-08-31)

This page links to the detailed topics.

Source capture: `cambiumf325-reset-config-upgrade.har` (245 entries, 2026-08-31T14:51:52 to 2026-08-31T17:17:26, WebInspector). Raw file stays in the secure bench directory.

Device host: `169.254.1.1`. Requests to other hosts (browser telemetry, extensions) omitted: 11.

This summary lists device operations only. It carries no credentials, tokens, keys, or bodies.


## What the capture did

- Unit: Force 300-25 (SKU 55) at 169.254.1.1 running 5.11.1.
- config_export before the reset, reset_to_def with mask=1, reboot, set_account_params, config_import, config_export after.
- Firmware uploaded with upload_sw_image_local, triggered with upgrade_sw_image_local (type=device), polled with get_upgrade_status, then reboot. This is the upgrade path on 5.11 and newer.
- After the upgrade the banks read 5.12.0 and 5.11.1.


## Request sequence

[Read this topic](reset-capture-summary--request-sequence.md).
