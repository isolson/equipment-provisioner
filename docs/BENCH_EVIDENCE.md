# Bench Evidence SOP

This page links to detailed topics.

Use this procedure for device API, firmware, configuration, and verification
work. Read the evidence before you change a handler. A prose contract does not
replace a capture from the device.

Use `docs/EVIDENCE_RUNBOOK.md` for the per-vendor capture steps,
`docs/EVIDENCE_CONTRIBUTING.md` for the issue and PR flow, and
`bench-evidence/INVENTORY.md` for the current gap list.


## Evidence has two locations

Keep the evidence index and redacted structure in git. Keep raw captures and
device backups in the secure evidence directory on the bench host.

The default bench-host directory is:

```text
/var/lib/provisioner/bench-evidence/
```

Set `PROVISIONER_BENCH_EVIDENCE_ROOT` when a development machine uses a mounted
copy. The repository contains the redacted index under
[`bench-evidence/`](../bench-evidence/README.md). The deploy script excludes
HAR files and `.context` files.


## Current Tachyon bench records

[Read this topic](BENCH_EVIDENCE--current-tachyon-bench-records.md).

## Required evidence for a new model

[Read this topic](BENCH_EVIDENCE--required-evidence-for-a-new-model.md).

## Management VLAN transition

[Read this topic](BENCH_EVIDENCE--management-vlan-transition.md).

## Current Cambium bench records

[Read this topic](BENCH_EVIDENCE--current-cambium-bench-records.md).

## Fixture values and witnesses

Structure fixtures at `fixture_version: 2` carry a `values` map. Generate it
with `scripts/redact_bench_fixture.py`. The map holds only `fleet_policy`,
`role`, and `device_default` fields; device-default keys that look dynamic
(address, name, serial, MAC, identity) are skipped. Secrets never appear.

Set `fixture_witness: baseline` when the export came from a unit that
received our baseline. Set `fixture_witness: role` for a working field radio
with other policy values; it witnesses only the role set and device defaults.


## Bench acceptance protocol

[Read this topic](BENCH_EVIDENCE--bench-acceptance-protocol.md).

### Bench override for the first run

[Read this topic](BENCH_EVIDENCE--bench-acceptance-protocol.md).

## Manifest

[Read this topic](BENCH_EVIDENCE--manifest.md).

## Capture procedure

[Read this topic](BENCH_EVIDENCE--capture-procedure.md).

CAUTION: Do not paste raw HAR or backup content into chat, issues, or pull requests. Do not place raw files in the repository checkout. Use the secure evidence directory on the bench host.

## Agent troubleshooting procedure

[Read this topic](BENCH_EVIDENCE--agent-troubleshooting-procedure.md).

## Review checklist

[Read this topic](BENCH_EVIDENCE--review-checklist.md).
