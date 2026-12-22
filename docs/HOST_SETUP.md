# Host Setup

The provisioner runs on a Linux host that drives a MikroTik switch and (optionally) a touchscreen kiosk UI. This doc covers the recommended hardware, SSH access, and deployment workflow.

The installer creates `/var/lib/provisioner/bench-evidence` with mode `700`.
Store raw hardware captures there. See [Bench Evidence SOP](BENCH_EVIDENCE.md)
for the required files and access procedure.

## Recommended hardware: Lenovo ThinkPad Yoga 11e

The ThinkPad Yoga 11e is the canonical kiosk host:

- **x86_64** — required for MikroTik Netinstall (no ARM Netinstall binary exists)
- **Touchscreen** — Wacom AES, recognized as `Wacom HID 515F Pen/Finger/eraser` by libinput
- **Convertible** — auto-rotation via the lid accelerometer (`accel-display` iio device), wired up by `auto-rotate.service`
- **Quiet** — fanless, fits on a network rack
- **Cheap** — used units are widely available

Other x86 hardware works too (Dell OptiPlex 3050, Wyse 5070, HP EliteDesk 800 G2), but you give up touchscreen and rotation. The auto-rotate daemon is inert on hardware without an `accel-display` sensor — it exits 0 cleanly and the systemd unit stays dormant.

## SSH access

The kiosk image creates a `serveradmin` user with sudo and an authorized key. From a dev workstation:

```bash
ssh -i ~/.ssh/id_conductor serveradmin@<host-ip>
```

### 1Password SSH agent

If your dev machine's `~/.ssh/config` sets `IdentityAgent` to the 1Password agent for `Host *`, the agent burns through auth attempts with its own keys before `id_conductor` is offered. The host then disconnects with "Too many authentication failures".

Workaround — explicitly bypass the agent and the host's `IdentitiesOnly`:

```bash
unset SSH_AUTH_SOCK
ssh -i ~/.ssh/id_conductor -o IdentitiesOnly=yes serveradmin@<host-ip>
```

Or add a per-host alias in `~/.ssh/config`:

```
Host provisioner
    HostName 192.168.10.50
    User serveradmin
    IdentityFile ~/.ssh/id_conductor
    IdentitiesOnly yes
    IdentityAgent none
```

## Deploying code

`scripts/deploy.sh` rsyncs the working tree to `/opt/provisioner/` on the host and restarts `provisioner-web`. Defaults to `serveradmin@192.168.10.50`; override with `PROVISIONER_HOST` / `PROVISIONER_USER`.

Production deploys run from a checkout of the `production` branch — the script refuses other branches unless given `--allow-branch` (for hardware-testing a feature branch), and records the deployed commit in `/opt/provisioner/.deployed-rev`. See `docs/BRANCHING.md` for the promotion, hotfix, and rollback flows.

The script auto-detects `~/.ssh/id_conductor` and passes `-i KEY -o IdentitiesOnly=yes` to both rsync and the inline ssh calls, so the 1Password-agent issue above doesn't affect it. Override with `SSH_KEY=/path/to/other_key` or set `SSH_OPTS=` to use whatever your `~/.ssh/config` provides.

### Copying config templates (operator only)

The deploy script syncs code, not the active data repo. After deploying code,
the operator copies changed templates separately. Connect with the SSH access
settings above, then run on the host:

```bash
sudo -n cp /opt/provisioner/configs/templates/{vendor}/{file} /var/lib/provisioner/repo/configs/templates/{vendor}/{file}
```

## Config files: `/etc` vs `/opt`

`provisioner-web.service` reads its config from `/etc/provisioner/config.yaml` (set in the unit's `ExecStart`). The deploy script rsyncs the repo to `/opt/provisioner/`, which means **`/opt/provisioner/config.yaml` is NOT read at runtime**.

When applying config changes:

```bash
unset SSH_AUTH_SOCK
scp -i ~/.ssh/id_conductor -o IdentitiesOnly=yes config.yaml \
    serveradmin@<host>:/tmp/cfg.new
ssh -i ~/.ssh/id_conductor -o IdentitiesOnly=yes serveradmin@<host> \
    'sudo -n install -o root -g root -m 0644 /tmp/cfg.new /etc/provisioner/config.yaml && \
     rm /tmp/cfg.new && sudo -n systemctl restart provisioner-web'
```

### Secrets: `/etc/provisioner/provisioner.env`

Secret values live in `/etc/provisioner/provisioner.env` (root, `0600`), which the unit loads with `EnvironmentFile=`. `config.yaml` refers to them as `"${VAR}"`. This includes the bench switch login, `PROVISIONER_SWITCH_USERNAME` and `PROVISIONER_SWITCH_PASSWORD`. `scripts/setup_switch.sh` writes both. `network.management.switch_username` and `network.management.switch_password` read them (also when `config.yaml` has no line for them). An empty username means `admin`. The switch reconcile loop and the setup readiness check use it. It is separate from `MIKROTIK_PASSWORD`, which is for the MikroTik devices being provisioned. If it is not set, the switch login falls back to the MikroTik device credential.

The file uses systemd syntax, not shell syntax. Do not `source` it with bash: an unquoted value can cause a syntax error, and bash prints the offending line (the secret) in the error. `scripts/update_switch_script.sh` reads the file with the systemd quoting and escape rules.

Verified business router and switch mode jobs send an operator-supplied factory label login to Ops. Set `FACTORY_LOGIN_OPS_URL` to the HTTPS base URL of the Ops API and `FACTORY_LOGIN_PROVISIONER_API_KEY` to the provisioner-only factory-login key in this file. Use the final URL. The provisioner does not follow redirects. If the URL lacks HTTPS or the key is missing, the provisioner stops before changing the wired mode.

## systemd capabilities

`provisioner-web.service` runs as `root` but with a restrictive `CapabilityBoundingSet`. Two non-obvious capabilities are required:

| Capability | Why |
| ---------- | --- |
| `CAP_NET_BIND_SERVICE` | Spawned `netinstall-cli` binds UDP/67 (BOOTP). Without this, even root can't bind — the BOOTP path fails with "Permission denied", which is confusing under `User=root`. |
| `CAP_SETUID`, `CAP_SETGID` | Display wake uses `sudo -u kiosk env DISPLAY=:0 xset …` to drive the kiosk's X server. Without these in the bounding set, sudo's `setuid()` call fails silently and wake-on-device-connect falls back to backlight-only (which doesn't actually turn the panel back on). |

If you edit the unit, keep both lines:

```ini
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_RAWIO CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
```

(`CAP_SETUID`/`SETGID` go in the bounding set only — sudo gets them via its setuid bit, it just needs the bounding set to permit the elevation.)

## Related

- [docs/KIOSK_ARCHITECTURE.md](KIOSK_ARCHITECTURE.md) — how the kiosk session is constructed (startx, openbox, auto-rotate, display sleep/wake)
- [docs/mikrotik-netinstall.md](mikrotik-netinstall.md) — why x86 is required for Netinstall
