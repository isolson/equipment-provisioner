# Scripts

## setup.sh (recommended)

Unified setup script that runs all steps in order: install, credentials, switch detection, switch config, and service startup.

```bash
# Run directly
sudo bash scripts/setup.sh

# Or one-liner from a fresh machine
curl -sSL https://raw.githubusercontent.com/isolson/equipment-provisioner/main/scripts/bootstrap.sh | sudo bash
```

**Steps:**
1. Installs system dependencies and provisioner (calls `install.sh`)
2. Prompts for device credentials (Cambium, Tarana, Tachyon passwords)
3. Adds temporary IP on `eth0` so the Pi can reach the switch at `192.168.88.1`
4. Waits for a MikroTik switch to be plugged in (polls with spinner, 5 min timeout)
5. Configures the switch (calls `setup_switch.sh` with auto-confirm)
6. Creates management VLAN (`eth0.1990`) and verifies connectivity
7. Starts `provisioner-web` service and prints a ready banner

Each step is idempotent and skips completed work on re-runs. Ctrl+C during the switch wait skips that step. Setup log is written to `/var/log/provisioner-setup.log`.
