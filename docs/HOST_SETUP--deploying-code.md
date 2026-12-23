# Host Setup

## Deploying code

`scripts/deploy.sh` rsyncs the working tree to `/opt/provisioner/` on the host and restarts `provisioner-web`. Set `PROVISIONER_HOST` and `PROVISIONER_USER` for your bench host.

Production deploys run from a checkout of the `production` branch — the script refuses other branches unless given `--allow-branch` (for hardware-testing a feature branch), and records the deployed commit in `/opt/provisioner/.deployed-rev`. See [Branching & Deployment Contract](BRANCHING.md) for the promotion, hotfix, and rollback flows.

The script passes `-i KEY -o IdentitiesOnly=yes` to both rsync and the inline ssh calls when a key is configured, avoiding the 1Password SSH agent issue in [SSH access](HOST_SETUP--ssh-access.md). Override with `SSH_KEY=/path/to/other_key` or set `SSH_OPTS=` to use whatever your `~/.ssh/config` provides.

### Copying config templates (operator only)

The deploy script syncs code, not the active data repo. After deploying code,
the operator copies changed templates separately. Connect using [SSH access](HOST_SETUP--ssh-access.md), then run on the host:

```bash
sudo -n cp /opt/provisioner/configs/templates/{vendor}/{file} /var/lib/provisioner/repo/configs/templates/{vendor}/{file}
```
