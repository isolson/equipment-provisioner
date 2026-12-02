# Ubiquiti Wave Device Configuration

## HAR Analysis Required

To complete the implementation, bench evidence is needed to confirm:

1. The complete `/services` response and apply response.
2. The safe canonical fields for syslog, watchdog, SSH, UNMS, LLDP, web, and NTP.
3. The Wave Nano VLAN 12 transition and reconnect path.
4. A no-config backup and a known-good post-apply backup.

### How to Capture HAR

1. Open Wave device web UI in Chrome/Firefox
2. Open Developer Tools (F12) > Network tab
3. Perform the operation (change password, configure SNMP)
4. Right-click > Save all as HAR
5. Analyze the captured requests
