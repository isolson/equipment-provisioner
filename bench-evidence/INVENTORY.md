# Capture inventory and gaps (2026-09-02)

This page links to the detailed topics.

- Teltonika TSW202 TSW2_R_00.01.10.4: record added 2026-11-18. Factory backup is from 10.1 before the first write; run 1 disconnected at NTP, and the idempotent re-run passed the hardening, VLAN, management move, and two read-backs. Production login, RADIUS, SNMP polling, PoE load test, and physical power cycle are not claimed.
- MikroTik GPEN21 SwOS Lite 2.21: record added 2026-11-18. Factory page captures are from 2.17; the device backup was empty. Known-good page captures are empty because the unit was off the bench at export time.

Classification of the bench files on hand, by evidence record. Raw files live
on the bench host under `/var/lib/provisioner/bench-evidence/` and in the
local mirror `~/bench-evidence-staging/`. "Good" means usable as the record's
fixture source. "Re-check" means capture again before use.


## Tachyon TNA-303L-65: the 1.12.x to 1.15 migration

[Read this topic](INVENTORY--tachyon-tna-303l-65-the-112x-to-115-migration.md).

## Tachyon TNA-301, TNA-303X, tn-110-prs, tns-100

[Read this topic](INVENTORY--tachyon-tna-301-tna-303x-tn-110-prs-tns-100.md).

## Cambium

[Read this topic](INVENTORY--cambium.md).

## Ubiquiti Wave

`ubiquti-login-setup-upgrade-mgmtvlan.har` (record, management VLAN not
proven). Firmware GMC/GMP/MGMP 3.4.4 and 4.1.1. No exports. No no-config or
known-good backup.


## MikroTik

`postnetinstall.rsc` is a bench artifact. The other `.rsc` files are site
router and switch configs, not provisioner evidence.


## Other captures

`tachyon-radiusadd.har`, `tachyon-signal.har` (June), and
`portal.tcs.taranawireless.com.har` (May): process captures with no record.
Summarize with `scripts/summarize_har.py` before use.


## What is missing, per record and step

[Read this topic](INVENTORY--what-is-missing-per-record-and-step.md).
