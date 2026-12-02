# Capture summary: Force 300-25: dual-bank upgrade to 5.11.1 (2026-08)

This page links to the detailed topics.

Source capture: `cambium_169.254.1.1_5.11.1dualbanktestsuccess.har` (195 entries, 2026-05-28T17:51:09 to 2026-05-28T17:57:28, WebInspector). Raw file stays in the secure bench directory.

Device host: `169.254.1.1`. Requests to other hosts (browser telemetry, extensions) omitted: 5.

This summary lists device operations only. It carries no credentials, tokens, keys, or bodies.


## What the capture did

- Unit: Force 300-25 (SKU 35) at 169.254.1.1.
- First pass used local_upload_image and get_upload_status, then reboot (the running firmware before this pass was older than 5.11).
- Second pass, now running 5.11.1, used upload_sw_image_local, upgrade_sw_image_local (type=device), get_upgrade_status, then reboot.
- Both banks read 5.11.1 at the end.


## Request sequence

[Read this topic](upgrade-capture-summary--request-sequence.md).
