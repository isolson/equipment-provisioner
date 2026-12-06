# Image and host instructions

Code deploys to `/opt/provisioner/`; data lives in `/var/lib/provisioner/repo/`; runtime config is `/etc/provisioner/config.yaml`. The operator runs `scripts/deploy.sh`, which syncs code only, not repo templates or `config.yaml`. Pydantic uses default `extra=ignore`; stale vendor keys parse harmlessly and defaults backfill. Templates must exist in the data repo on the ThinkPad Yoga. Production deploys use the `production` branch.

Do not add `xset s off` or `xset -dpms` to openbox autostart. The kiosk uses native X DPMS for idle off. Operator edits to `systemd/provisioner-web.service` must preserve `CAP_SETUID` and `CAP_SETGID` for `sudo -u kiosk` in `provisioner/display.py`, or wake-on-connect falls back to backlight-only.

Read `docs/HOST_SETUP.md`, `docs/BRANCHING.md`, and `docs/KIOSK_ARCHITECTURE.md` before related changes. The latter covers `image/auto-rotate.py` and `image/auto-rotate.service`. Agents must follow the root restrictions on deploys, host access, systemd units, and runtime config.
