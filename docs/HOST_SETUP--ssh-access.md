# Host Setup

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
