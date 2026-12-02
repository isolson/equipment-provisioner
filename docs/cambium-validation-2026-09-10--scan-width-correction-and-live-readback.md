# Cambium bench validation — 2026-09-10

## Scan-width correction and live readback

The initial 24-field acceptance omitted scan bandwidth because the handler
classified it as device-owned. Both earlier post-fix exports contain mask `3`
(20/40 only). This did not satisfy the deployment requirement.

The handler now selects `19` (20/40/80 MHz) for Force 300 and 4518, and `51`
(20/40/80/160 MHz) for all 46xx model numbers, including 4600C. Selection runs
in the standard SM JSON-import and set_param paths. It preserves explicit
AP/PTP mode settings. The mask is now fleet-owned and verified exactly. Model
selection is necessary because 4518 and 46xx share a template family.

After the scoped handler deployment and service restart, automatic provisioning
ran again. Both bench radios then had mask `19`; the follow-up tool needed no
scan write. Fresh standard-authenticated readbacks passed **25 baseline fields**
plus matching Wi-Fi, SNMP RO, and SNMP RW credentials. Frequency lists for all
three enabled widths were empty, meaning all country-permitted channels are
scanned. A preliminary redundant set_param call on the already-correct 300-25
returned false; the follow-up read-only check confirmed the desired state.

Both radios report **5.11.1 in both firmware banks** in this capture. The
300-25 factory-run export already reported 5.11.1 in both banks, so this scan
correction did not establish a new firmware transition. An earlier prose
summary labeling the final 300-25 result 5.12.0 was incorrect; use the saved
readback version.

This establishes configuration/readback acceptance, not RF association at
every width or cold-power persistence. No 46xx is connected; its 160 MHz policy
has code tests and the 4616 HAR as reference, but needs live qualification.

Validation: **87 focused tests passed**; full suite **928 passed, 4 skipped**,
with the same pre-existing operator-action error-message test failure noted
above. Python 3.9 syntax parsing passed. Provisioner and kiosk watchdog were
restored and active after the scoped deployment.

Private host evidence:

- `cambium/scan-policy-2026-09-10/deployment.json`, original source/test backups,
  and review patch under `/var/lib/provisioner/bench-evidence/`.
- Each model's `live-2026-09-10/scan-policy-before.private.json`,
  `scan-policy-after.private.json`, and `scan-policy-summary.json`.
- Isolated test logs `scan-final-focused.private.txt` and
  `scan-final-full.private.txt` in the existing 303L test workspace.

Deployed Cambium handler SHA-256:
`3ad7f59bd83b5145562093bb7a7ee9b5a3770e4549913f6832ec2c097a6c1b9c`.
The older hashes above remain historical deployment records. These changes are now integrated into tracked source; see the
[reconciliation record](RECONCILIATION_2026-09-10.md). The private recovery patch
is retained as historical provenance.
