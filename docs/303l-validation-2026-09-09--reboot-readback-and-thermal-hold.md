# TNA-303L-65 bench validation — 2026-09-09

## Reboot readback and thermal hold

Read-only capture at `2026-09-09T21:43:02Z`, after the operator reported a reboot,
confirmed all 138 baseline fields, four station profiles and their keys, SNMP,
factory account preservation, and both firmware banks at 1.15.1 rev 8541.
There were no baseline mismatches and zero reported wireless peers. Automatic
provisioning remained paused, so this check did not reapply settings. The
operator said reboot; a full power removal has not been confirmed.

The operator subsequently reported that the device was hot. Advised disconnecting
PoE and allowing it to cool; AP testing is on hold. No measured temperature,
thermal limit comparison, or cause is established. Do not attribute the heat to
provisioning attempts without evidence. Confirm PoE source suitability and
installation/ventilation before resuming powered testing.
