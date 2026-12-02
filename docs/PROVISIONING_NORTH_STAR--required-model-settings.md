# Provisioning North Star

## Required model settings

Some models need a network setting in addition to the radio role. Wave Nano
requires management VLAN 12 in the standard deployment. This is a model
requirement, not a technician memory step or an optional site field.

After the bench path is verified, the sanitized Wave Nano baseline must carry
VLAN 12. The workflow must also check the switch port, the host VLAN 12
interface, and the reconnect path before it applies the setting. The workflow
must stop when that path is not ready. Customer, tower, IP, and credential
values remain job-specific.

The supplied Wave Nano HAR does not include the VLAN 12 transition. It remains
process evidence until that transition and the post-change reconnect are
captured and verified.

For Tachyon, the handler does not create `mgmt_vlan_enabled` fields. The
wired port and the wireless backhaul must use one coherent tag set: the wan
zone management block, the wired port flag, and the VAP flag. The 1.15
baseline carries all of them, the contract requires them
(`required_fields`), and the verifier compares them. A 1.12 export has no
port or VAP flag, and 1.15 firmware treats a missing flag as off, so the unit
ends with no management address (Tachyon ticket open, no fixed firmware).
The provisioner therefore never imports a 1.12 export onto 1.15. A 1.12 unit
is upgraded first and then receives the tracked 1.15 baseline. The SM
profile list is fleet policy (the same SSID set on every SM in the fleet);
its shared passphrase is prepared from host credentials before the first
secured-profile POST, then checked by `apply_secrets`. Firmware 1.15 rejects
new secured profiles without a passphrase. Standard root credentials are
applied separately and checked with a fresh login.
