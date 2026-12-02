# Vendor Hardware Notes

## Tachyon

### Firmware 1.15.x config shape

Firmware 1.15.x uses a full export with these top-level keys:

`ethernet`, `network`, `services`, `system`, `version`, and `wireless`.

The `ethernet` section contains `ports`. The `network` section contains mode,
port-forwarding, routes, and zones. Do not place `ethernet` below `network`.

Some older exports omit fields that the 1.15.x device accepts as required
defaults. The handler fills these paths before apply:

- `system.description`, `system.latitude`, and `system.longitude`
- `services.cloud.enabled`
- `services.snmp_traps.port`
- `services.snmp.v3.ro.encryption_mode`
- `services.ssh.password_login`
- `network.zones.wan.lldp_forward`
- `network.zones.wan.carrier_drop`
- `network.zones.wan.dhcp.enabled_options`
- `ethernet.ports.eth0.network.mgmt_vlan_enabled`
- Radio VAP isolation and management VLAN fields

The checked-in TNA-303L-65 `SM/default.tar` template uses the old
`network.ethernet` location and lacks many full-export fields. The handler
moves that section to top-level `ethernet` and merges the archive with live
configuration. For this legacy archive path, list entries merge by index so
the device keeps required fields that the archive omits. New templates must
use the 1.15.x full-export shape.

Full exports contain per-device values and secrets. Do not copy a device export
into a tracked template without removing those fields and testing the result.
