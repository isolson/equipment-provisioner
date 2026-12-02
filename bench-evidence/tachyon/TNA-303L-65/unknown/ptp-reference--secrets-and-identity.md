# TNA-303L-65 customer-network PTP reference (2026-09-27)

## Secrets and identity

A template never holds these values. The placeholder names the source that must supply the value.

| Path | Placeholder |
|---|---|
| `wireless.radios.wlan0.vaps[0].security.wpapsk.passphrase` | `<secret: per-link PTP key, source not decided>` |
| `wireless.radios.wlan0.vaps[0].sta_profiles.profiles[].security.wpapsk.passphrase` | `<secret: host credentials.tachyon.wpa_key>` |
| `wireless.radios.wlan1.vaps[0].security.wpapsk.passphrase` | `<secret: wlan1 key, purpose not confirmed>` |
| `system.users[].password` (2 accounts) | `<secret: device login from the Ops render-credential contract (sixtyops/treehouse-architecture docs/api-reference/ops-render-credentials.md)>` |
| `services.snmp.v2.ro.community` | `<secret: host credentials.tachyon.snmp_community>` |
| `services.snmp.v2.rw.community` | `<secret: host credentials.tachyon.snmp_write_community>` |
| `services.snmp.v3.*.password` (off) | `<secret: not used, v3 off>` |
| `services.snmp_traps.community`, `.password` (off) | `<secret: not used, traps off>` |
| `system.auth.radius.auth_secret` (auth method `local`) | `<secret: not used, RADIUS off>` |
| `wireless.radios.wlan0.vaps[0].ssid` | `<identity: link SSID from the PTP workflow>` |
| `system.hostname`, `system.name`, `system.description`, `system.location`, `system.latitude`, `system.longitude` | `<identity: site values from the PTP workflow>` |
| `network.zones.wan.custom_mac.address`, `wireless.radios.wlan0.vaps[0].bssid.mac` | `<identity: unit value, never copied>` |
| `network.zones.wan.ip.ipaddr`, `.gateway`, `.alt_local_ip.ipaddr`, `.dataBridgeStaticIp.ipaddr`, `services.ping_watchdog.addresses[0]`, `services.remote_syslog.server` | `<address: masked>`. The DHCP address and the site network supply these. |
