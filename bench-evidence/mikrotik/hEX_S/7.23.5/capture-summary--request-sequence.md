# hEX S (E60iUGS ARM): package update and wired modes

## Request sequence

The device update and initial transition capture used SSH/SFTP:

1. Read resource/package/RouterBOARD information and export the configuration.
2. Upload the ARM NPK with SFTP and verify its remote size.
3. Reboot; reconnect and read RouterOS 7.23.5.
4. Stage `/system routerboard upgrade`; reboot and read RouterBOOT 7.23.5.
5. Read the wired layout, apply Router mode, and read back its role flags.
6. Apply Switch mode and read back bridge membership, forwarding, NAT and DHCP.
7. Restore Router mode, verify the same fields, and export the configuration.

The deployed `/network-modes` page was subsequently exercised with Chromium:
Inspect → Switch → Router. Both applications returned successful authenticated
readbacks with no page JavaScript errors. The private
`wired-modes-ui.private.har` and screenshot record that provisioner UI sequence;
`ui-verification.json` records its results. The device was left in Router mode.
