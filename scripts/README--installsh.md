# Scripts

## install.sh

Installation script called by `scripts/setup.sh` (or run directly for manual installs; see `image/chroot-install.sh` for the x86_64 ThinkPad Yoga 11e kiosk image).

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
5. Installs systemd services (`provisioner`, `provisioner-web` — enable only one; see `docs/KIOSK_ARCHITECTURE--companion-services.md`)
6. Generates an SSH key (legacy GitHub deploy-key step; automatic GitHub sync is no longer used)
7. (Optional) Configures legacy kiosk mode: X11, Openbox, Chromium auto-login (note: `install.sh` writes `xset s off`/`xset -dpms`, whereas the current kiosk image in `image/chroot-install.sh` uses native X DPMS — see `docs/KIOSK_ARCHITECTURE--display-sleepwake.md`)

**Supported distros:** Debian, Ubuntu, Raspberry Pi OS, Armbian (apt-based), RHEL/CentOS (yum-based), Arch (pacman).
