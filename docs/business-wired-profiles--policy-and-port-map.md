# Business wired profiles — hEX S bench release

## Policy and port map

| Network | VLAN | Router gateway | Switch behavior |
| --- | --- | --- | --- |
| Internal / management | 10, native untagged | 192.168.10.1/24 | Management 192.168.10.2/24; gateway 192.168.10.1 |
| IoT | 20, tagged | 192.168.20.1/24 | Bridged on trunks |
| Guest | 40, tagged | 192.168.40.1/22 | Bridged on trunks |
| OpenRoam | 70, tagged | 192.168.70.1/23 | Bridged on trunks |

- Router: ether1 is WAN. Switch: ether1 is the trusted uplink trunk.
- ether2, ether4 and ether5 are trunks: native 10, tagged 20/40/70.
- ether3 and SFP are Internal access ports. No forced PoE changes are made.
- Router supplies DHCP on all four networks, WAN NAT and the standard
  inter-network firewall. Switch has no DHCP server, NAT or IP forwarding.
- SSH, HTTPS and Winbox are restricted to Internal. HTTP, FTP, Telnet and API
  services are disabled. IPv6 forwarding and input are blocked until a
  business IPv6 policy is defined.
- Syslog and NTP target **100.126.15.28**. DNS uses 100.126.15.20 and 9.9.9.9.
  The router includes the standard UniFi DHCP option 43 and inform-port remap.
- Current device credentials are retained. Identity is serial-bound and
  unassigned; no customer, site slot or inventory claim is created.

The switch address is the first-switch default. Do not install two units at
192.168.10.2 on one business LAN. Additional switch addressing needs an explicit
profile before deployment.
