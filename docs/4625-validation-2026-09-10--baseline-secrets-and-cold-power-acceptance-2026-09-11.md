# Force 4625 bench validation — 2026-09-10

## Baseline, secrets and cold-power acceptance — 2026-09-11

The automatic port-4 run reported success. Independent authenticated readback
then passed all 25 expected baseline fields against the resolved template and
handler SM scan policy. The 4625 scan mask is **51 (20/40/80/160 MHz)**. The
wireless encryption/security selectors read 2 / 1, and the live WPA key, SNMP
read-only and SNMP read-write values each matched their nonempty stored
standards. Only match booleans were retained, not secret values or raw configs.

Fresh standard login/config readback succeeded. Factory and empty-password
attempts were explicitly rejected, with a new successful standard login and
readback after each rejection. Both firmware banks remained 5.11.1.

With automatic clients paused, port 4 was powered off for ten seconds. Switch
link-down was verified and its original PoE mode restored. After boot, the
complete independent baseline, scan mask, secret-match, firmware and login
checks passed again. This establishes cold-power persistence on this unit.

RF status still reported connected frequency 0 and connected bandwidth 0
(connection-state enum 1). No AP association/traffic acceptance is claimed.
Management VLAN 12 configuration is covered by baseline readback; DHCP and
management reachability through the intended AP path remain unverified.
Likewise, the scan mask proves configured widths, not an RF association test
at each width. The operator was asked to make the intended test AP available
and aim the unit for those remaining checks.

Evidence: root-private `acceptance-2026-09-11/checks-before-power.json`,
`power-cycle.json` and `checks-after-power.json` under the model evidence root.
The kiosk and provisioning service were restored after the checks.
