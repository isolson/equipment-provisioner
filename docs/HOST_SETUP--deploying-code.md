# Host Setup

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
