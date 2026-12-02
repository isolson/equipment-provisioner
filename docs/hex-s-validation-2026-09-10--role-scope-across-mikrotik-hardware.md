# hEX S package update and wired modes — 2026-09-10

## Role scope across MikroTik hardware

Business router and Business switch are deployment roles, not model names.
The requested role matrix is:

| Hardware | Requested roles | Current bench qualification |
| --- | --- | --- |
| hEX S (E60iUGS ARM) | Business router; Business switch | Configuration transitions verified on 7.23.5 |
| hEX PoE | Business router; Business switch; Infrastructure switch | Upstream port profile validated; role integration and end-to-end checks pending |
| RB5009 | Business router; Business switch; Infrastructure switch | Pending model-specific profiles and bench validation |

Infrastructure switch is a separate role. Its management, VLAN, uplink and
fleet-enrollment policy must be defined in its own profile; the flat bridge
used by Business switch is not an infrastructure profile. The existing
Netinstall/ZTP pipeline remains separate until that integration is specified.

Keep the existing `router` and `switch` API/evidence identifiers for the
business roles. Port layout, package architecture and supported transitions
must be checked for each exact model and firmware. Do not copy the E60iUGS
six-port/ARM layout assumptions to hEX PoE or RB5009 or mark either validated
from this hEX S result. Their role implementations belong in the MikroTik
handler, with no model branches in the shared engine or UI.
