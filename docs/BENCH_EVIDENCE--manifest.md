# Bench Evidence SOP

## Manifest

The manifest is versioned. It identifies the evidence without storing a device
serial or a secret.

```yaml
vendor: tachyon
model: TNA-303L-65
firmware: 1.15.1-rev-8541
config_role: SM
unit: unit-a
captured_utc: 2026-08-31T00:00:00Z
artifact_purpose: process-evidence
reusable_template: false
canonical_template_status: not-included
operations:
  - upgrade
  - config-apply
result: success
notes: "Record the confirmed endpoint or schema fact."
```

Use a bench unit label, such as `unit-a`, in the manifest. Do not use a serial
number in a committed file.

Set `config_role` to the role of the captured upload (`AP`, `SM`, or `PTP`).
For AP captures, record the directional profile when it is known. The model
and firmware family are separate facts: a shared family does not make every
model an AP. Use the handler's model hint only for known models and record an
explicit mode for ambiguous models.

Record bench transitions under `transitions:` as
`{from, to, result}` with `from`/`to` in `fresh`, `sm`, `ap`, `ptp` and
`result` in `success`, `failure`. A later `failure` row withdraws the
transition. Declare `no_config_backup: missing` while the exact
pre-first-apply backup is outstanding; the record then needs no `no-config`
fixture and `fresh->sm` stays unproven.

Set `artifact_purpose: process-evidence` and `reusable_template: false` for
raw HAR and device-backup records. These files prove the device process. They
are not config templates. A capture can contain customer names, tower names,
SSIDs, credentials, or other device identity. `canonical_template_status`
records whether a separate sanitized template exists. Keep that template in
the approved asset tree only after it has been reviewed and bench-tested.

Check evidence before handler work:

```bash
python scripts/check_bench_evidence.py \
  --vendor tachyon \
  --model TNA-303L-65 \
  --firmware 1.15.1-rev-8541
```

Run the command on the bench host for the full check. Run it with
`--repo-only` in a checkout when the raw evidence is not mounted. The command
reports file names and metadata only. It does not print HAR or backup content.
On the bench host, run the command with `sudo -n` because the raw evidence root
is root-owned.
