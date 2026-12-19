# Scripts

## install.sh

Main installation script. Installs the provisioner on an OrangePi or similar ARM Linux device.

```bash
# Full install
sudo ./scripts/install.sh

# Enable kiosk mode (Chromium fullscreen on boot)
sudo ./scripts/install.sh kiosk

# Disable kiosk mode
sudo ./scripts/install.sh disable-kiosk

# Uninstall
sudo ./scripts/install.sh uninstall
```

**What it does:**
1. Installs system dependencies such as Python, Git, VLAN, and iproute2.
2. Creates directories: `/opt/provisioner`, `/etc/provisioner`, `/var/lib/provisioner`
3. Creates Python virtualenv and installs pip dependencies
4. Copies config files to `/etc/provisioner/`
5. Installs systemd services (`provisioner`, `provisioner-web`)
6. Generates SSH deploy key for GitHub config repo access
7. (Optional) Configures kiosk mode: X11, Openbox, Chromium auto-login, screen blanking disabled

**Supported distros:** Debian, Ubuntu, Raspberry Pi OS, Armbian (apt-based), RHEL/CentOS (yum-based), Arch (pacman).
