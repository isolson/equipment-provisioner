# Force 4625 bench validation — 2026-09-10

## Operator browser capture — 2026-09-11

The operator supplied `4625upgradeconfig.har` (336 entries), captured September
11 from approximately 14:34–14:42 UTC for the operations below. Its SHA-256 is
`0c9eb5d6dfc97762e249e62cec3b2c111dcdfdb11dc252f9f33ef4074d84c5ad`.
The original is retained privately, without replacing earlier captures, at
`/var/lib/provisioner/bench-evidence/cambium/ePMP-4625/intake-2026-09-11/`.

Observed sequence (session tokens and values omitted):

| UTC | Operation | Evidence limit |
| --- | --- | --- |
| 14:34:00 | POST `set_param` | Parameter write requested; response body absent |
| 14:34:21 | POST `local_upload_image` with `get_upload_status` polling | HTTP 200; upload body and operation response bodies absent |
| 14:35:53 | POST `reboot` | Reboot requested; response body absent |
| 14:38:11 | POST `set_param` | Parameter write requested; response body absent |
| 14:39:52 | POST `set_account_params` | Account write requested; no proof of fresh standard login or old-login rejection |
| 14:40:12 | POST `set_param` | Parameter write requested; response body absent |
| 14:40:30 | POST `reboot` | Second reboot requested |
| 14:42:32 onward | `get_param` configuration readbacks | Active `cambiumCurrentuImageVersion=5.11.1`, alternate `cambiumCurrentuImageIVersion=5.9.0` |

There are 110 upload-status requests, one legacy upload request, two reboot
requests and no observed explicit `local_upgrade` or `config_import` operation.
The final active/alternate versions are repeated in four captured readbacks.
This supersedes the earlier statement that no operator browser capture exists;
it does not establish both banks at 5.11.1 or an automatic provisioning pass.
The capture does not independently establish its starting firmware version.

The handler already implements `local_upload_image` plus `get_upload_status`,
so this confirms its legacy endpoint choice. Because the upload request body
and completion response are omitted, it cannot resolve the earlier curl exit
52 failure, identify the multipart details, or prove completion status 7. Do not
change the upload implementation by guessing those missing details.

Account and parameter writes are process evidence, not approved defaults.
Remaining acceptance includes independent standard-login success/default-login
rejection, baseline and security readback, intended channel-scan widths,
dual-bank completion, AP/VLAN traffic and cold-power persistence. No raw HAR,
account values, session headers or complete configuration is committed.
