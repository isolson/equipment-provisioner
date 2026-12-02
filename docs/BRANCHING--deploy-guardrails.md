# Branching & Deployment Contract

## Deploy guardrails

`scripts/deploy.sh` enforces four guardrails so a bad tree can't quietly land on the host:

1. **Pre-deploy test gate.** The full `pytest` suite runs before anything is pushed; a failure aborts the deploy. Bypass only with `--skip-tests` (prints a warning). This is the gate that would have caught PR #98 shipping with two failing `test_setup_api.py` cases.
2. **Branch guard + loud warning.** Off-`production` deploys still require `--allow-branch`, and now print a prominent banner so a stray feature-branch deploy is never silent.
3. **Rollback snapshot.** Every deploy first copies the current on-host tree to `/opt/provisioner.prev` (excludes `venv`/`.git`). Roll back the last deploy in one command:

   ```bash
   ./scripts/deploy.sh --rollback      # restores /opt/provisioner.prev + restarts + health-checks
   ```

   (The git-based rollback below is still the way to reach an *older* revision than the immediately-previous one.)
4. **Post-deploy health check.** After the restart the script verifies the service is `active`, has no traceback/import error in the last 60s of logs, and serves `/health` and `/api/ports`. A failure exits non-zero and prints the `--rollback` command — the deploy is not reported as successful.

On kiosk hosts, the script also restarts `kiosk-watchdog.service` after the
web service restart. The health check requires that watchdog to be active.
