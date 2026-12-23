# Bench Evidence SOP

## Current Tachyon bench records

The exact final-firmware record for `TNA-303L-65` on `1.15.1 rev 8541` is
indexed at `bench-evidence/tachyon/TNA-303L-65/1.15.1-rev-8541/`. The record
includes the transition HAR, the reset/restore HAR, the exact post-reset
no-config fixture, and the known-good post-apply backup; see
[`bench-evidence/INVENTORY.md`](../bench-evidence/INVENTORY.md) for current
transition status.

The 303L record is also process evidence. Its secure HAR and backups may
contain device or site identity. They are not templates. The separately
bundled 303L SM asset is a sanitized library asset, not a copy of the raw
backup, and still requires the evidence and hardware gates below.

The exact final-firmware record for `TNA-301` on `1.15.1 rev 55177` is
indexed at `bench-evidence/tachyon/TNA-301/1.15.1-rev-55177/`. The secure
bench host has the transition HAR and the supplied with-config TAR at the
matching raw path. The exact no-config backup and a post-apply device backup
are still missing. Do not mark this evidence set complete until both backups
are captured.

The TNA-301 record documents the overall upgrade and config-apply process. It
is an AP-configured, tower/customer-specific capture. It is process evidence,
not a canonical config template, and must not be copied into the standard
asset library. Do not use it as the default config for TNA-302. TNA-301 and
TNA-302 share a firmware/config family, but TNA-301 upload packaging defaults
to AP and TNA-302 upload packaging defaults to SM. TNA-303X remains
role-ambiguous and requires an explicit mode. An AP asset also needs a
directional profile when the library has directional profiles. Standard
provisioning remains the verified SM baseline until an operator selects a
post-provision AP profile.

The supplied Wave Nano HAR is indexed at
`bench-evidence/ubiquiti/Wave-Nano/unknown/`. It records setup, configuration,
upgrade, and reboot requests. Its configuration has
`network.interfaces.data.mgmtVLAN: null`; it does not prove the VLAN-12
transition. The firmware version and device backups are also missing. Keep it
as process evidence only. Do not use it as a canonical template.

The current Tachyon support scope is TNA-301, TNA-302,
TNA-303X, and TNA-303L. The checked-in records provide process evidence for
TNA-301 and TNA-303L. Do not claim hardware validation for TNA-302 or TNA-303X
until their model-specific evidence is captured and checked in. TNA-305X,
TNA-305A, and TNS-100 are out of scope until their evidence exists.

### Standard evidence directory layout (all vendors)

```text
<vendor>/<model>/<firmware>/
  manifest.yaml
  capture-summary.md          # redacted request sequence + what the capture did
  upgrade.har
  config-apply.har
  # Use workflow.har when one capture covers both operations.
  reset.har                   # optional
  no-config.device-backup.json
  known-good.device-backup.json
  no-config.structure.json
  known-good.structure.json
```

`capture-summary.md` is committed in the repository record and copied beside
the raw HAR on the bench host. It is the first thing to read. It names the
endpoints, form fields, status codes, and firmware the device reported. It
never contains a credential, token, key, or body.

The four raw files are sensitive. Store them only in the secure bench
directory. The two `*.structure.json` files are redacted fixtures. Commit them
with the manifest when they contain no credentials, tokens, keys, PSKs, serials,
or private network data.

Use separate `upgrade.har` and `config-apply.har` files, or use one
`workflow.har` file when it contains both complete operations. Keep the original
capture name in the manifest notes.
