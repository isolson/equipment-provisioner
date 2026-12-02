# TNA-303L-65 bench validation — 2026-09-09

## Initial automatic run

The radio was detected on port 4, isolation VLAN 1994. The deployed revision
marker was `4deb4c9-dirty isolson/failed-device-bench 2026-09-02T19:54:13Z`.
The running code differs substantially from this local checkout; do not deploy
this checkout over it to reproduce the test.

- Both banks initially reported 1.12.2 rev 7665.
- The first update reached 1.15.1 rev 8541 on bank 2, which became active.
- Config upload and the configured readback checks passed.
- The secrets phase failed because its single live-config read failed.
- The second firmware update did not run. Bank 1 remained at 1.12.2 rev 7665.
- A subsequent diagnostic login and config read succeeded.

The initial failed run's config included VLAN 12 at
`network.zones.wan.management.vlan`. It preserved `eth0=true`, `wlan0` VAP 0
`true`, and `wlan1` VAP 0 `false` for `mgmt_vlan_enabled`. The station profile
list was empty, and the SNMP community did not match the intended host setting.
Comparisons were performed
in memory; no secret values belong in this report.
