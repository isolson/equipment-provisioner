# Force 4625 bench validation — 2026-09-10

## Expanded acceptance on the returned unit — 2026-09-11

After the operator returned the 4625 to port 4, its corrected settings matched
all **33** expected fields before any configuration write. Readback confirmed
WPA2-only mask 5, AES-256 selector 2, VLAN priority 0 and crash reporting 0.
The four previously omitted template fields were already correct on this unit;
the defect was lack of reliable application and verification on future runs.

A broader numeric audit compared 403 shared fields against the three supplied
4518/4616/Force 300-25 captures. Consensus differences were NTP runtime state,
a reboot counter, the already-approved NTP mode, and installer-user enablement.
The initial audit found installer disabled and incorrectly left it disabled.
The operator clarified that the reset device must receive the captured account
configuration: HAR entry 252 explicitly enables installer and sets its password.
Installer is required across **all Cambium models**, not only the 4625/4626.
Incidental shared defaults and model-specific settings are not fleet requirements.

A scoped deployment inserted the four new policy fields into the existing
live handler without replacing unrelated handler behavior. Both 3K and 4K SM
templates were updated in the code and active data-repository paths to include
the complete policy. Deployment hashes and prior-file backups are privately
retained in `cambium/policy-correction-2026-09-11/deployment.json` and siblings.
The actual unit already matched; no redundant configuration write was needed.

A second ten-second PoE-off test verified port-4 link loss. After boot, the
**deployed** handler and active template resolved all 33 fields and passed every
comparison. WPA and SNMP values matched their nonempty stored standards, both
firmware banks were 5.11.1, and fresh standard login/readback succeeded before
and after explicit factory/empty-password rejection. This supersedes the
expanded-policy persistence gap above. It is readback/persistence evidence for
the operator-corrected unit, not a new factory-to-provisioned trial.

The result is retained in `acceptance-2026-09-11/checks-operator-corrected.json`,
`power-cycle-expanded.json` and `checks-expanded-after-power.json` under the
4625 evidence root. No RF association was present, so AP traffic and VLAN 12
DHCP/reachability over the intended wireless path remain separate acceptance
checks. Provisioner-web and kiosk-watchdog were restored.

Validation: 76 focused tests passed (1 skipped); full isolated suite 985 passed
(5 skipped, 1 warning) on host Python 3.13. Python 3.9 syntax, all templates,
repository evidence and documentation checks passed. Historical fixtures retain
their original values; the dated policy correction is the explicit supplement.


### Cambium-wide installer correction (2026-09-11)

[Read this topic](4625-validation-2026-09-10--cambium-wide-installer-correction-2026-09-11.md).
