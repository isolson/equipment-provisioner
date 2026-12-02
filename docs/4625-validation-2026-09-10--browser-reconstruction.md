# Force 4625 bench validation — 2026-09-10

## Browser reconstruction

The supplied `cambium4616.upgraderesetconfig.har` already covers a successful
4616 upgrade from 5.11.0 to 5.11.1. Its reviewed request sequence is in
[`ePMP_4616/5.11.1/capture-summary.md`](../bench-evidence/cambium/ePMP_4616/5.11.1/capture-summary.md).
It establishes upload, explicit upgrade with `type=device&debug=true`, status
polling, and reboot. It does not establish the 4625's older 5.9.0 workflow.

A Chromium/Playwright investigation on the provisioner opened the actual
4625 interface and recorded private HARs. The factory UI displayed an admin
password prompt. Attempts to proceed subsequently encountered application
login failure: HTTP 200 with `success: 0` and message key
`max_user_number_reached`. A verified port-5 PoE cycle did not establish that
the lockout was cleared; a subsequent browser login returned the same key.
Explicit logout requests were also sent for sessions from our own captures.
No successful browser firmware upgrade is established.

The reconstructed sequence to complete is: log in; complete the forced admin
password prompt using the stored standard; open **Tools → Software Upgrade**;
select the reviewed AX firmware file; start the upgrade; wait for the device's
completion status; then reboot and independently read both firmware banks.
For 5.9.0, the device JavaScript selects `local_upload_image` and
`get_upload_status`. Keep this reconstruction separate from an executed,
successful hardware transition.

Browser automation must bind every device connection to the selected VLAN
interface. When Chromium uses an interface-bound proxy, explicitly disable
its implicit link-local bypass (`bypass: "<-loopback>"`). Earlier diagnostic
attempts without this explicit setting are not isolation-qualified evidence.
Some diagnostic runs replayed the device's previously captured static UI
assets to avoid asset-download timeouts; label that replay in any derived
evidence. Raw captures and their hashes are retained in
`browser-capture-manifest.private.json` beside the other private evidence.

Always check application login success and explicitly log out during cleanup.
HTTP 200 and closing a browser do not establish successful authentication or
release its server-side session. An unattended browser harness is still a
development aid here, not a qualified provisioning path.

Six retained browser HARs contain no configuration/password write, firmware
upload, or reboot request. After capture cleanup, `provisioner-web` and
`kiosk-watchdog` were restored and confirmed active. Documentation checks pass.
