# Business wired profiles — hEX S bench release

## Provenance and validation

The router asset is adapted from the [canonical business router configuration](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/docs/operations/business-router-canonical.rsc)
and [business router standard](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/docs/operations/business-router-standard.md).
The switch applies the VLAN, addressing and L2 policy from the [business switch standard](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/architecture/48-business-switch.md),
adapted to the verified E60iUGS ports. These code-owned mode assets are under
`configs/templates/mikrotik/modes/`; they are not standard deep-merge templates
or site renderers. Their deployment includes these assets under `/opt/provisioner`.

The [evidence record](../bench-evidence/mikrotik/hEX_S/7.23.5/capture-summary.md)
contains the initial flat-profile history and subsequent business-profile checks.
Router passed 66 configuration checks; switch passed 48. All four router VLANs
returned DHCP offers from their correct scopes. Only Internal replied to gateway
ICMP; IoT, Guest and OpenRoam did not. RoMON enable/disable, private key storage,
and router/key persistence across a software reboot passed.

Browser-driven role changes and advanced controls passed without page errors.
Synthetic UDP probes verified Internal → IoT forwarding and blocked IoT →
Internal, Guest → Internal/IoT, and OpenRoam → Internal/IoT. These probes do
not qualify every client protocol or same-VLAN isolation. The full automated
suite passed 983 tests, with 5 skipped (host Python 3.13).

Login acceptance remains pending: the label login is retained, and the target
standard credential source must be selected and verified with a fresh session.
Do not mark this unit ready for deployment on the strength of role checks alone.

WAN Internet/NAT traffic (deferred by the operator), upstream switch forwarding, syslog receipt, NTP synchronization and a physical power cycle
remain deployment acceptance checks. These are not inferred from configured
settings or the gateway tests.
