# hEX S package update and wired modes — 2026-09-10

This page links to the detailed topics.

**Latest:** [Business wired profiles](business-wired-profiles.md) supersedes the
initial flat routing/bridging profiles described below. It records VLAN policy,
advanced management, current addresses and packet-test results.

The E60iUGS ARM unit is on provisioner port 1, connected through its ether2 LAN
port. Its label credentials are stored privately on the bench host. Initial
login/readback used interface-bound IPv6 SSH; IPv4 SSH also succeeded with a
source address explicitly selected from the device's management subnet.

RouterOS was updated from 7.20.7 long-term to 7.23.5 long-term using the official
ARM NPK. RouterBOOT was subsequently updated to 7.23.5. Separate reboot/readback
checks verified both versions. No Wi-Fi packages or Netinstall were involved,
and the device was not given an Internet route through the provisioner.

The host was missing `arping`, which its MikroTik detection path requires.
Installing Debian's `iputils-arping` made the interface/source-bound ARP probe
succeed. The Debian installer now includes that dependency. Fingerprint probe
ordering and vendor registries were not changed.


## Mode workflow

[Read this topic](hex-s-validation-2026-09-10--mode-workflow.md).

## Evidence and limits


[The evidence record](../bench-evidence/mikrotik/hEX_S/7.23.5/capture-summary.md)
contains sanitized role counts and both successful transitions. Original
exports, package provenance, and version readbacks are under
`/var/lib/provisioner/bench-evidence/mikrotik/E60iUGS/live-2026-09-10/`.

This validates package installation and role configuration/readback. WAN/LAN
traffic, DHCP service delivery to a client, and role persistence across a power
cycle are separate acceptance checks. No fresh-factory baseline, fleet
registration, or deployment qualification is claimed by the mode check.


## Role scope across MikroTik hardware

[Read this topic](hex-s-validation-2026-09-10--role-scope-across-mikrotik-hardware.md).

## Ops contract reconciliation


[Ops configuration handoff](ops-config-handoff.md) records the existing upstream
contract, API gaps and hardware-profile status. The business labels above name
the requested roles; this capture validates only the simple routing/bridging
mechanics, not the complete business VLAN/security policy. Ops owns those
profiles and the infrastructure lifecycle. Its `hEX S` alias currently points
to the older RB760iGS and must be disambiguated before rendering for E60iUGS.
