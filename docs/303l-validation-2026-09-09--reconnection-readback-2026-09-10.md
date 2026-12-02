# TNA-303L-65 bench validation — 2026-09-09

## Reconnection readback — 2026-09-10

The operator reconnected the 303L. It was observed waiting for boot with no
provisioning in progress. Automatic provisioning was stopped before readback;
the preceding 30-minute service log contains zero config-POST attempts or
successful config-POST messages. This avoids masking persistence by reapplying
settings.

Independent readback at `2026-09-10T13:43:24Z`, with the service inactive,
confirmed all 138 baseline fields with no mismatches, both banks at 1.15.1 rev
8541, all four station profile keys, SNMP, and preserved non-password account
fields. Fresh standard-root authentication/config access succeeded; factory and
empty credentials were explicitly rejected, with successful standard logins
between the negative probes. Evidence is in timestamped `persistence-*` private
backups and review summaries, plus `persistence-stop-service-log.private.txt`.

The operator subsequently confirmed complete PoE power removal from the 303L.
The pre-reapplication readback therefore passes the final cold power-cycle
persistence gate, including standard root authentication. Web and kiosk
watchdog services were restored after capture and display wake was issued.
