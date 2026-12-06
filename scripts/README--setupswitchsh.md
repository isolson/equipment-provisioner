# Scripts

## setup_switch.sh

Detects and configures a MikroTik switch for the provisioner's VLAN setup.

```bash
# Auto-detect switch and configure
sudo ./scripts/setup_switch.sh

# Specify the switch IP. The script prompts for credentials.
sudo ./scripts/setup_switch.sh --ip 192.168.88.1


# Skip password change prompt
sudo ./scripts/setup_switch.sh --skip-password-change

# Non-interactive (auto-confirm). Supply the password through the environment.
sudo PROVISIONER_SWITCH_PASSWORD='<switch-password>' ./scripts/setup_switch.sh --yes
```

**What it does:**
1. Scans common IPs and ARP table for MikroTik devices (by MAC OUI)
2. Connects via SSH (default: admin with empty password)
3. Uploads and imports the RouterOS config script
4. Configures VLANs 1990-1996, bridge, trunk port, and webhook scripts

Do not pass a password as a command-line argument. The script accepts an
interactive prompt or the `PROVISIONER_SWITCH_PASSWORD` environment variable.

When the script sets a new switch password, it saves it as
`PROVISIONER_SWITCH_PASSWORD` in `/etc/provisioner/provisioner.env`. It also
saves the `--username` value as `PROVISIONER_SWITCH_USERNAME`. It does
not change `MIKROTIK_PASSWORD`, which is for the MikroTik devices being
provisioned. Restart `provisioner-web` to load the new value.

The RouterOS template is at `configs/templates/mikrotik_switch_provisioner.rsc`.
