# Bench Evidence SOP

## Review checklist

For a new model or hardware API change, review these items:

- The exact model and firmware appear in `manifest.yaml`.
- The captured upload role and AP profile are recorded when known.
- Upgrade and configuration-apply HAR files exist in the secure bench path.
- Both device backups exist in the secure bench path.
- Redacted structure fixtures contain no private data.
- Raw files are not tracked by git and are not in the pull request.
- The vendor document records the confirmed behavior.
- A regression test covers each confirmed behavior.
- The Python 3.11+ compatibility, template, documentation, committed-evidence, and full test gates pass.
- The pull request records the bench result without device secrets.
