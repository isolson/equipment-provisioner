# Hardware evidence handoff

## Storage and references

Keep original HAR files and device exports outside Git on the provisioner:

```text
/var/lib/provisioner/bench-evidence/<vendor>/<model>/<firmware>/
```

Use root-owned directories with mode `700` and files with mode `600`. This
directory is separate from deployed code and runtime config templates. Retain
originals without overwriting an earlier capture; record the original filename,
capture time, purpose, and SHA-256 digest in private provenance metadata.

Use `~/bench-evidence-staging/` outside the checkout for local intake. Keep it
private with the same directory/file permissions. Copy files from Downloads;
do not move or delete the originals until the host copies are verified.

Commit reviewed manifests, capture summaries, and redacted fixtures under the
matching `bench-evidence/<vendor>/<model>/<firmware>/` record. Reference that
record from handler notes, tests, issues, and validation reports. Read its
summary before inspecting raw evidence. Never print raw headers, URLs with
query values, bodies, credentials, or device identities into tool output.

Raw exports are process evidence. Create and verify a separate sanitized
template before using any export as a new-deployment default.

## Current access gaps

Downloads enumeration was denied by macOS. The user subsequently uploaded seven
HARs and seven Tachyon TAR exports. All 14 are now privately staged, hash-verified,
and reviewed locally; see [the intake report](evidence-intake-2026-09-09.md) for
observations and integrity records. The reset HAR has an exact config readback
match to the supplied 303L baseline backup.

Bench access is now working: the earlier SSH failure was an unknown host key,
not a changed key. All 14 raw uploads have been copied into the host's private
intake directory and their hashes verified. See the
[303L validation record](303l-validation-2026-09-09.md) for the live investigation.

Next: reconcile the archived files with the existing model records and finish
the live validation. Capture only the remaining gaps before marking any exact
model/firmware/role validated.
