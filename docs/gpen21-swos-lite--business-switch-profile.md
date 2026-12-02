# MikroTik GPEN21 SwOS Lite bench notes

## Business-switch profile

The bench profile created VLANs 10, 20, 40 and 70 on all three ports (member
bitmask `0x7`), strict VLAN mode, default VLAN 10 untagged, SFP1 as uplink,
SNMP off, and management static at `192.168.10.{1+unit}`, reachable only on
VLAN 10. Write order was `vlan.b`, `fwd.b`, `snmp.b`, then `sys.b`; the
management address change drops the connection.

Identity is limited to 15 characters. `th.echoshores.sw03` was truncated, so
the tested identity was `echoshores.sw03`. SwOS Lite has no default gateway
setting; the switch answers only hosts on its `192.168.10.0/24` LAN. Reach it
from the site LAN or router. PoE out “auto on” powers 802.3af/at devices;
“force on” is for passive-PoE devices only and can damage other devices.
