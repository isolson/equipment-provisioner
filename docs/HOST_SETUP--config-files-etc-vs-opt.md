# Host Setup

## Config files: `/etc` vs `/opt`

`provisioner-web.service` reads its config from `/etc/provisioner/config.yaml` (set in the unit's `ExecStart`). The deploy script rsyncs the repo to `/opt/provisioner/`, which means **`/opt/provisioner/config.yaml` is NOT read at runtime**.

When applying config changes, keep `/etc/provisioner/config.yaml` root-only (`0600`) to match `provisioner/host_config.py`, because the file can hold host device credentials:

```bash
unset SSH_AUTH_SOCK
scp -i ~/.ssh/<deploy-key> -o IdentitiesOnly=yes config.yaml \
    <user>@<host-ip>:/tmp/cfg.new
ssh -i ~/.ssh/<deploy-key> -o IdentitiesOnly=yes <user>@<host-ip> \
    'sudo -n install -o root -g root -m 0600 /tmp/cfg.new /etc/provisioner/config.yaml && \
     rm /tmp/cfg.new && sudo -n systemctl restart provisioner-web'
```

### Secrets: `/etc/provisioner/provisioner.env`

Secret values live in `/etc/provisioner/provisioner.env` (root, `0600`), which the unit loads with `EnvironmentFile=`. `config.yaml` refers to them as `"${VAR}"`. This includes the bench switch login, `PROVISIONER_SWITCH_USERNAME` and `PROVISIONER_SWITCH_PASSWORD`. `scripts/setup_switch.sh` writes both. `network.management.switch_username` and `network.management.switch_password` read them (also when `config.yaml` has no line for them). An empty username means `admin`. The switch reconcile loop and the setup readiness check use it. It is separate from `MIKROTIK_PASSWORD`, which is for the MikroTik devices being provisioned. If it is not set, the switch login falls back to the MikroTik device credential.

The file uses systemd syntax, not shell syntax. Do not `source` it with bash: an unquoted value can cause a syntax error, and bash prints the offending line (the secret) in the error. `scripts/update_switch_script.sh` reads the file with the systemd quoting and escape rules.
