# Branching & Deployment Contract

## Phase-gate promotion (refactor epics)

After a refactor phase merges to `main` (see `docs/epic-vendor-isolation-refactor.md`):

1. In the production worktree: `git pull --ff-only` after promoting, then `./scripts/deploy.sh`.
2. Run the smoke checklist. If it fails, fix forward on `main` (or revert the story PR) and redeploy — don't leave production on a failed promotion (roll back, below).

### Smoke checklist (baseline, every gate — ~15 min)

1. `systemctl is-active provisioner-web` is `active`; `journalctl -u provisioner-web --since -5min` has no tracebacks (catches the boot-crash class from missed registry sites).
2. Kiosk touchscreen renders the port grid; `curl -s localhost:8080/health` returns 200 and `curl -s localhost:8080/api/ports` returns the port array. (Root-level liveness is `/health`; the port/status API is under `/api/`.)
3. `curl -s localhost:8080/setup/readiness` returns OK; setup UI loads.
4. Plug in one on-hand device → detection badge appears with the correct vendor.
5. Run one full provisioning cycle to COMPLETE.

Phase-specific additions:

- **UI phase (Story 5):** vendor names/colors/icons identical to before; vendor-metadata endpoint returns all vendors.
- **Registry capstone (Story 6):** detect + provision **two different vendors**; CLI vendor list intact; firmware checker enumerates all sources without import errors.
- **Fingerprint modularization (Story 7):** detection for every vendor type on hand, MikroTik first (`:8728` short-circuit ordering is the fragile part); simple-mode detection if a no-switch unit is available.
