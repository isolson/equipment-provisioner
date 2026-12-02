# Bench Evidence SOP

## Bench acceptance protocol

Run this list per model and firmware on one unit, on the dev bench host,
before any `transitions:` row is written:

1. Reset the unit. Capture `no-config.device-backup.json`. Provision SM. Read
   back and diff against the known-good values. The `fleet_policy` and
   `role` diff must be empty. Device defaults must equal the no-config
   capture. Record `fresh->sm`.
2. `sm->ap`, then `ap->sm`. Read back after each. Record any `mode_action`
   field that persisted after the return to SM as a finding.
3. `sm->ptp` (side A and side B with a partner), then `ptp->sm`. Same checks.
4. Standard provisioning from an AP unit and from a PTP unit (not restore).
5. Run `check_bench_evidence.py` on the host, `redact_bench_fixture.py`, and
   commit the manifest and fixtures.

### Bench override for the first run

A mode stays locked until its transitions are recorded, so the first bench run
needs a bench override. The override accepts `ap`, `ptp`, `router`, and
`switch` and opens named modes for one exact model and firmware, for at most
24 hours. This allowlist is separate from `MODE_REQUIREMENTS`; an override is
not evidence and does not add a qualification path:

```bash
sudo python scripts/qualification_override.py set --vendor tachyon \
  --model TNA-303L-65 --firmware "1.15.1 rev 8541" --modes ptp \
  --hours 4 --by <name> --reason "<why>" --dry-run
```

Run it once with `--dry-run`, then again without it. The file
`/var/lib/provisioner/qualification-override.json` (mode 600) records who set
the override and when it expires. The provisioner logs both each time the
override opens a mode. At the first check after the expiry, it deletes the file
and logs the re-lock. It also deletes a file with a set time in the future or
an expiry more than 24 hours after the set time. `status` shows the active override. `clear` ends it early.
Record the transitions in the manifest after the run. The override is not
evidence.
