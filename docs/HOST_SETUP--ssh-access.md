# Host Setup

## SSH access

The kiosk image creates an admin user with sudo and an authorized key. From a dev workstation:

```bash
ssh -i ~/.ssh/<deploy-key> <user>@<host-ip>
```

### 1Password SSH agent

If your dev machine's `~/.ssh/config` sets `IdentityAgent` to the 1Password agent for `Host *`, the agent burns through auth attempts with its own keys before your deploy key is offered. The host then disconnects with "Too many authentication failures".

Workaround — explicitly bypass the agent and enforce `IdentitiesOnly`:

```bash
unset SSH_AUTH_SOCK
ssh -i ~/.ssh/<deploy-key> -o IdentitiesOnly=yes <user>@<host-ip>
```

Or add a per-host alias in `~/.ssh/config`:

```
Host provisioner
    HostName <host-ip>
    User <user>
    IdentityFile ~/.ssh/<deploy-key>
    IdentitiesOnly yes
    IdentityAgent none
```
