# Force 4625 bench validation — 2026-09-10

## Successful second-bank upgrade on port 4 — 2026-09-11

The operator moved the 4625 to port 4. Fresh switch discovery and authenticated
model readback confirmed the device there. After startup, factory credentials
were explicitly rejected; the stored standard login succeeded. This observation
does not establish when the credential changed. Automatic provisioning was
paused for the controlled upgrade.

Preflight banks were active 5.11.1 and alternate 5.9.0. The executor used the
post-upgrade UI's explicit sequence confirmed in the operator HAR:

1. `upload_sw_image_local`, multipart field `image`: HTTP 200.
2. `upgrade_sw_image_local`, `type=device&debug=true`: HTTP 200.
3. `get_upgrade_status`, same form body: statuses 0 → 2 → 4 → 5 → 6 → 7,
   with success 1 and error 0.
4. `reboot`, `debug=true`: HTTP 200.
5. Fresh standard login, device identity comparison and independent config
   readback: **active 5.11.1 / alternate 5.11.1**.

The image was `ePMP-AX-v5.11.1.img`, SHA-256
`f58ed49f5e7bcad628795be8a8b79e43e2863a030193c7d08330548cd1ce2410`.
The transfer retained the diagnostic `Expect` suppression and 512 KiB/s cap.
These are observed execution settings, not proven required handler fixes.
The port-4 TCP snapshot showed over 37 MB acknowledged without reported
retransmissions, unlike the stalled port-5 attempts with the same capped
explicit-upload settings. This implicates the prior bench path but does not
isolate a switch port, cable, or power fault. Avoid port 5 for qualification
until its transfer problem is independently resolved.

Sanitized preflight and result JSONs are retained under
`/var/lib/provisioner/bench-evidence/cambium/ePMP-4625/second-bank-port4-2026-09-11/`.
The session was logged out, and provisioner-web and kiosk-watchdog were restored.

**Dual-bank firmware update is now verified on this unit.** This does not
qualify baseline/WPA2 configuration, channel scanning, AP connection, management
VLAN traffic or physical power-cycle persistence; those remain separate gates.
