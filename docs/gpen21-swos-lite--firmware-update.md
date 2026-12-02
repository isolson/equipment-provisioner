# MikroTik GPEN21 SwOS Lite bench notes

## Firmware update

The web UI obtains the latest version from
`http://upgrade.mikrotik.com/swoslite/gpen21/LATEST` and the image from
`http://upgrade.mikrotik.com/swoslite/gpen21/swos-gpen21-<major.minor>.bin`.
POST `/pboot` with body `*` (303 redirect to `/index.html` is normal), then
POST `/upgrade` as multipart field `blob` (200). `sys.b` field `i0c` becomes
1 when the image is staged. The version changes only after POST `/reboot` with
body `*`; the first three attempts appeared to fail because they skipped the
reboot.

For bench access, the host has factory addresses on each port VLAN. Use a
temporary network namespace with a macvlan on the port's VLAN interface, as
the TSW202 tool does.
