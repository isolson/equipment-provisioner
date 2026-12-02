# Cambium bench validation — 2026-09-10

## Factory evidence

4518 factory run 1: reset and reboot requests were accepted. Boot took several
minutes; the device eventually accepted factory login, and its baseline was
captured before automatic provisioning restarted. No PoE cycle was needed.
Switch inventory confirmed ether6 belongs to isolation VLAN 1996.

The automatic run then failed closed because the new RW field was absent from
the main process's explicitly constructed credential dictionary. Direct scripts
used the full config model and had masked that handoff gap. The main process
forwarding correction is covered by a new setup-level regression. Factory run 2 passed every automatic step. Independent readback confirmed all
24 baseline fields, matching Wi-Fi/SNMP RO/SNMP RW secrets, working standard
admin login/config access, and rejection of factory and empty passwords.

The Force 300-25 factory run 1 also passed every automatic step and the same
independent 24-field, secret, and authentication checks, after a captured
factory baseline with default login accepted. Its mask-1 reset/reboot sequence
is confirmed in the supplied HAR. Both units still need operator
AP/link, management VLAN DHCP/reachability, traffic, and power-cycle acceptance.
Do not mark either model fully hardware-validated from recovery alone.
