# Epic: Config Resolution & Provisioning Profiles

## Design principles

- **No engine changes.** Resolver sits above `provision()`; the property contract is untouched.
- **Vendor-isolation rules apply** (`AGENTS.md`): the resolver never enumerates vendors; per-vendor knowledge lives in handler traits / templates / (future) VendorSpec.
- **Backward compatible by construction:** no role + no replacement selected ⇒ byte-identical to today's resolution (regression-tested in R1).
- **Snapshots are the fleet memory:** every unit crossing the bench can leave a snapshot behind (R3/R4), so replacement coverage grows organically; fleet-data import (R7) is the later fallback for dead predecessors.
- **Secrets discipline:** PSKs/keys live in the data dir only, field-level redaction map defined in R0, masked in UI/logs/API lists.
