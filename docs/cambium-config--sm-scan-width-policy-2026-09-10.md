# Cambium ePMP Config API Reference

## SM scan-width policy (2026-09-10)

Standard SM provisioning must select scan widths by model:

| Hardware | Enabled widths (MHz) | `wirelessInterfaceScanFrequencyBandwidth` |
| --- | --- | --- |
| Force 300 family, ePMP 4518 | 20 / 40 / 80 | `19` |
| ePMP 46xx, including 4600C | 20 / 40 / 80 / 160 | `51` |

The captured Cambium UI defines a bitmask: 20=1, 40=2, 80=16,
160=32. `3` enables only 20/40; it does not mean three widths.
The uploaded Force 300-25 HAR sets `19` (entry 140), and the 4616 HAR
sets `51` (entry 189). Its captured UI explains that an empty per-width
frequency list scans all channels permitted by the device's country settings.
Operating channel width and scan-width selection are separate settings.

The deployed Cambium handler selects the mask when applying the standard SM
role (mode 2, PTP mode 1, protocol 1), on both JSON import and set_param paths.
This belongs in the handler because 4518 and 46xx share the ePMP-4K template
family. A shared template value alone cannot express this policy. The original
template remains intact; the prepared device payload contains the selected
mask. AP/PTP mode operations and partial naming updates retain their settings.
Unknown models do not receive a guessed mask.

Scan bandwidth is fleet policy and must be included in exact readback
acceptance. Earlier checks classified it as a device default and missed this
gap. After apply, log out, authenticate afresh with the standard credential,
read the mask, and inspect the frequency lists. Then confirm association to an
AP at the intended width, management VLAN DHCP/reachability, traffic, and
persistence after a cold power cycle. A correct mask alone does not prove RF
connectivity at every width. See the dated validation record for live results.


### SM security and management policy correction — 2026-09-11

The operator-reviewed SM standard requires `wirelessSecurityMethod=5`
(WPA2 only, inverted mask), `wirelessInterfaceEncryption=2` (AES-256),
`mgmtVLANVP=0`, and `crashReporterEnable=0`. These mappings are confirmed by
the 4625's captured 5.11.1 UI; the dated policy witness under
`bench-evidence/cambium/policy-correction-2026-09-11.json` records reference
observations and their disagreements. A matching WPA key is insufficient:
verify the authentication selector independently. Readback and cold-power persistence of all 33 updated baseline fields passed
on the returned 4625 using the deployed handler and active template. A new
factory provisioning trial and RF/VLAN traffic acceptance remain distinct.

Both SM family templates must include every declared fleet-policy field.
The completeness regression prevents omissions from silently shrinking the
verification set. Do not copy unreviewed device-default values merely because
several exports happen to agree on them.
