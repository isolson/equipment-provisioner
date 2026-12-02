# Capture inventory and gaps (2026-09-02)

## What is missing, per record and step

Steps: NC = no-config backup, UP = upgrade capture, CA = config-apply
capture, KG = known-good backup, SUM = capture summary, FIX = redacted
fixtures, TR = bench transitions recorded. Done = present. Open = to capture.
Runbook: `docs/EVIDENCE_RUNBOOK.md`. Flow: `docs/EVIDENCE_CONTRIBUTING.md`.

| Record | NC | UP | CA | KG | SUM | FIX | TR | Next step |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Cambium ePMP 4518 5.11.1 | done | done (in workflow.har) | done (in workflow.har) | done | done | done | open | Provision the factory unit on the bench after the endpoint fix; diff read-back against the no-config fixture; record `fresh->sm`. |
| Cambium ePMP 4616 5.11.1 | open | open | open | done | open | done (known-good) | open | Reset one 4616 with the laptop capture; export before and after; upload 5.11.1 twice. |
| Cambium ePMP 4625 5.11.1 | open | open | open | done (export on hand) | open | open | open | Create the record from the export; then a laptop capture as for the 4616. |
| Cambium Force 300-25 5.11.1 | open | done | done (reset.har) | done (role witness) | done | done | open | Provision one unit with our baseline and export it (baseline witness); export a factory unit. |
| Cambium ePMP 3K baseline | open | done | done | role witness only | done | done | open | Same as the Force 300-25 row; the 3K template stays unqualified until then. |
| Tachyon TNA-303L-65 1.15.1 | done (exact post-reset export, 2026-09-02) | done | done | done (15:26 hand-built working config; tracked SM template rebuilt from it) | done | done | open | Reset the bench unit, let the provisioner apply the rebuilt baseline with the host `wpa_key` set, export, diff against the fixture. That records `fresh->sm`. |
| Tachyon TNA-303L-65 1.12.4 (pre-migration) | open | n/a | n/a | done (production backup) | n/a | done | n/a | Never import this onto 1.15 (no port/VAP mgmt_vlan_enabled flags, unit loses its management address; Tachyon ticket open). Migration proof: upgrade a 1.12.4 unit on the bench, apply the tracked 1.15 baseline, export, confirm the management VLAN set and 4 profiles. |
| Tachyon TNA-303X 1.15.1 | open | open | open | done (export on hand, 1 profile) | open | open | open | Create the record; capture upgrade and apply on the bench. |
| Tachyon TNA-301 1.15.1 | open | done | done | open (AP capture only) | done | done | open | Export a post-apply backup; AP role stays process evidence. |
| Tachyon TNA-302, TNA-305X, TNA-305A, TNS-100 | open | open | open | open | open | open | open | Out of scope until a unit is on the bench. |
| Ubiquiti Wave Nano | open | done (in workflow.har) | done (VLAN not proven) | open | done | done (structure only) | open | Export before and after; capture the VLAN 12 transition with the reconnect. |
| Tarana G1 | open | open | open | n/a (operator id only) | open | open | open | Capture one operator-id apply and upgrade. |
| MikroTik | n/a | open | open (`.rsc` import) | open | open | open | open | Capture one netinstall and one `.rsc` import run. |
