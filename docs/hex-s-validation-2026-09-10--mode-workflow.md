# hEX S package update and wired modes — 2026-09-10

## Mode workflow

The dashboard's **Wired modes** link opens `/network-modes`. Select the port,
inspect it, then choose and apply a role. The API authenticates, checks physical
identity and firmware, verifies the supported layout, applies through the
vendor handler, and reads the state back. An unknown layout, changed device,
busy port, unqualified model/firmware, or failed readback is refused.

- **Business router** (`router`): ether1 WAN; ether2–ether5 and SFP bridged as LAN; IPv4/IPv6
  forwarding, the existing NAT rule, and DHCP client/server enabled.
- **Business switch** (`switch`): all six Ethernet/SFP interfaces bridged; forwarding, NAT, and
  DHCP client/server disabled. The existing management address and credentials
  are retained, so the management address must suit the deployment network.

The initial layout had NAT disabled. The bench normalized Router mode, then
verified Router → Switch → Router, ending in Router mode. The handler rejects
other hardware architectures, altered bridge/address/service layouts, and
backend-managed `phone-home` configurations. This is a wired role workflow,
not a replacement for the existing fleet Netinstall/ZTP pipeline.

Role descriptions and commands live in the handler. The web workflow consumes
those capabilities and the exact model/firmware evidence. Existing AP/PTP
qualification requirements and transition reports retain their prior behavior.
The wired workflow and its integration were deployed as scoped changes to the
existing application, with private file backups and before/after hashes.

An automated Chromium browser check exercised the deployed page through
Inspect → Switch → Router. Both applications returned verified device readbacks,
and the page had no JavaScript errors. The device was left in Router mode.
A successful explicit mode application clears an earlier login failure without
marking a full provisioning run successful. The unique label login is a
temporary per-port override; after a service restart, use **Device login** on
this page to enter it again. It was not added to fleet-wide credentials.

The final regression suite passed 970 tests, with 5 skipped, on Python 3.13.
Python 3.9 syntax compatibility was checked separately; no Python 3.9 runtime
test is claimed.
