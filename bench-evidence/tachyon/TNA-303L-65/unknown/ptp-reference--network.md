# TNA-303L-65 customer-network PTP reference (2026-09-27)

## Network

Customer-outbuilding and business PTP links use no VLAN. Isaac decided this on 2026-09-28. The link is untagged. Each radio gets its management address by DHCP on that untagged network.

| Setting | Target value | Value in the export |
|---|---|---|
| Network mode | `bridge` | `bridge` |
| WAN zone address | DHCP, untagged: the management address | DHCP |
| Management VLAN 12 (`network.zones.wan.management.enabled`) | off | off |
| Data VLAN (`dataVlan`) | off | off |
| Port VLANs | none | VLAN 101 on every port |
| WLAN VAP | zone `wan`, MTU 1500 | zone `wan`, MTU 1500 |

The export carries VLAN 101 on every port. A PTP profile for these links does not copy it.

The local LAN address (`network.zones.wan.alt_local_ip.ipaddr`) is the same on each radio. It does not pass across the PTP link, so it is not a field management address. Use the DHCP address.

The export lists six Ethernet ports (`eth0` to `eth5`). A TNA-303L-65 has one physical port, `eth0`. Two bench units with the same model, board (`tam-110-prs`), and firmware (1.15.1 rev 8541) both show one port in the live status (`/cgi.lua/status?type=ethernet`). One of them had the six ports in its saved config only. The extra ports are config state, not hardware. A profile sets `eth0` only.
