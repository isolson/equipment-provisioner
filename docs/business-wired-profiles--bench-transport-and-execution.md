# Business wired profiles — hEX S bench release

## Bench transport and execution

The business subnet overlaps the host LAN. Device connections bind both the
isolated interface and a 192.168.10.254/32 source. No host LAN route is replaced.
The MikroTik handler selects ARP discovery using the existing bench source;
the shared detection flow consumes that capability. Previous vendor probe
ordering is retained; the two business addresses are appended to MikroTik's
registered address list.

For tagged traffic, bench switch port 1 uses PVID 1991, `tag-stacking=yes` and
`frame-types=admit-all`. This carries inner customer VLANs inside that port's
outer isolation VLAN. The other bench ports were not changed. Configure and
verify equivalent isolation before testing tagged traffic on another port.

The executor imports a complete bench profile over SFTP/SSH. It runs RouterOS
syntax dry-run first, applies on-device across the management-address change,
reconnects, checks identity and policy, then removes the uploaded file. Dynamic
firewall counter rules survive cleanup; old static bridge VLAN rows are removed
before rebuilding the profile. An import exit code alone never means success.

MikroTik SSH login, command, and config-import errors omit device replies and
command text from reported failures. RouterOS can echo a password-bearing line
when it rejects an import. Successful read-back output remains available to
the handler; callers must still keep secret reads out of job results and logs.
Diagnose rejected imports in the protected bench evidence workflow described in
[BENCH_EVIDENCE.md](BENCH_EVIDENCE.md), not by enabling raw response logging.

This is an interim credentialed bench reconfiguration flow. It does not perform
Netinstall, install the fleet reset-default state, derive KDF credentials, or
implement the Ops claim/enrollment contract. A factory reset still uses the
unit's existing reset configuration. Those lifecycle features belong to the
Ops epic and [configuration handoff](ops-config-handoff.md).
