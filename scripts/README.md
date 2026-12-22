# Scripts

Setup and installation scripts for the provisioner system. All scripts require root.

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

## bootstrap.sh

Curl one-liner target. Installs `git`, clones the repo to `/opt/provisioner`, and runs `setup.sh`.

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

## setup_network.sh

Creates VLAN subinterfaces on the OrangePi for isolated device provisioning.

```bash
# Full setup with persistence (/etc/network/interfaces or netplan)
sudo ./scripts/setup_network.sh setup

# Quick setup (no persistence, for testing)
sudo ./scripts/setup_network.sh quick

# Show current VLAN interface status
sudo ./scripts/setup_network.sh status

# Remove all VLAN interfaces
sudo ./scripts/setup_network.sh cleanup
```

**Environment variables:**
| Variable | Default | Description |
|----------|---------|-------------|
| `PROVISIONER_INTERFACE` | `eth0` | Physical interface connected to switch trunk |
| `PROVISIONER_VLAN_START` | `1991` | First VLAN ID |
| `PROVISIONER_NUM_VLANS` | `6` | Number of provisioning VLANs |
| `PROVISIONER_LOCAL_IP` | `169.254.1.2` | IP assigned to each VLAN interface |
| `PROVISIONER_MIKROTIK_LOCAL_IP` | `192.168.88.11` | /32 source IP added to each provisioning VLAN for MikroTik default subnet reachability |

**Creates interfaces:**
- `eth0.1991` through `eth0.1996` — provisioning ports (`169.254.1.2/24` and `192.168.88.11/32` each)
- `eth0.1990` — management VLAN (192.168.88.10/24, for switch webhooks)

## setup_switch.sh

Detects and configures a MikroTik switch for the provisioner's VLAN setup.

```bash
# Auto-detect switch and configure
sudo ./scripts/setup_switch.sh

# Specify the switch IP. The script prompts for credentials.
sudo ./scripts/setup_switch.sh --ip 192.168.88.1

# Use a custom RouterOS script instead of the built-in one
sudo ./scripts/setup_switch.sh --config /path/to/custom.rsc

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

## update_switch_script.sh

Updates the port monitoring script on an already-configured MikroTik switch. Use this after modifying `configs/templates/port-monitor-update.rsc`.

```bash
sudo ./scripts/update_switch_script.sh
```

This is a smaller, targeted update — it does not reconfigure VLANs or bridge settings.

## tsw202_business_switch.py

Bench runner for the Treehouse business-switch profile on a Teltonika
TSW202. The opt-in provisioner handler uses this runner so bench and kiosk
provisioning share the same request order and checks. The profile is the data file
`scripts/tsw202_business_switch_profile.json`. Its authority is the Business
Switch Standard (`architecture/48-business-switch.md` in
treehouse-architecture). The file lists each TSW202 deviation from it.

Connect the switch to the bench port and set `--iface` to that port's
provisioner VLAN interface: port N uses `enp3s0.199N`. The default
`enp3s0.1993` is port 3. The 2026-11-18 Echo Shores run used port 1 and
`--iface enp3s0.1991`.

Use a separate mode-0600 credentials file for each unit, for example
`/root/tsw202-echoshores-sw02.env`. Factory TSW202 units have a unique password
on the label; the factory username paired with `admin01` does not work. After firmware update, the switch
may drop the next HTTPS connection (seen at the NTP step as
`RemoteDisconnected`). Re-run the same command; the tool is idempotent and
continues from the settings that differ.

```bash
# Plan only (no device writes)
sudo /opt/provisioner/venv/bin/python scripts/tsw202_business_switch.py \
    --cred-file /root/tsw202-unit2.env --serial DEVICE_SERIAL --unit 2 --site lakeview \
    --trust-new-cert \
    --firmware-dir /var/tmp/tsw202 --dry-run

# Apply
sudo /opt/provisioner/venv/bin/python scripts/tsw202_business_switch.py \
    --cred-file /root/tsw202-unit2.env --serial DEVICE_SERIAL --unit 2 --site lakeview \
    --firmware-dir /var/tmp/tsw202
```

Before it sends a credential or API request, the tool reads the TLS peer
certificate and checks its SHA-256 pin for --serial. The pin file defaults to
/var/lib/provisioner/tsw202-pins.json and is mode 0600. Use --trust-new-cert
on the direct bench link for first use or after an approved certificate
change. The tool records the pin before login. Every HTTPS request checks the
same pin. A mismatch during a run stops the tool; it does not accept a changed
certificate automatically. --cert-sha256 can pin a fingerprint that the
operator has verified out of band.

The provisioner omits `--serial` because the unauthenticated status endpoint
does not return it. First register the switch on the direct bench link with
the dry run above. Before login, the runner must find exactly one serial
for the peer certificate in the pin file. It checks the authenticated
serial against that entry. Unknown and shared certificates stop the job.

On the Debian 13 kiosk, both services use `systemd-run` to start each job
with `PrivateNetwork=yes`. The service checks that the runner has a separate
network namespace, then uses its existing `CAP_NET_ADMIN` to attach a macvlan
on the selected port. The runner checks that only loopback and that macvlan
are present before it sets addresses or reads credentials. If setup fails,
the job stops. There is no fallback to the host network.

The kiosk runner has only `CAP_NET_ADMIN`. Neither service needs
`CAP_SYS_ADMIN` or a unit change. Systemd removes the private network when
the job exits and limits the run to 29 minutes. Kiosk backups go under
`/var/lib/provisioner/bench-evidence/tsw202-backups/` because the home
directories are read-only. The standalone root command above still uses
`ip netns`.

**What it does:**
1. Creates a temporary network namespace with a macvlan on `--iface`
   (default `enp3s0.1993`, provisioner port 3) holding 192.168.1.250/24 and
   192.168.10.250/24. Neither address is added to the host namespace. The
   namespace is removed on exit.
2. Logs in with the label credentials from `--cred-file`, a root-only env file
   with the shell-quoted keys `TSW202_LABEL_USERNAME` and
   `TSW202_LABEL_PASSWORD`. No secret is printed or passed as an argument.
3. Saves a pre-change configuration backup once per serial under
   `/root/tsw202-backups/` (mode 0600).
4. Upgrades to the profile firmware if needed. The image in `--firmware-dir`
   must match the profile MD5.
5. Applies the hardening and builds the VLANs with single-item requests
   (`/api/bulk` is not atomic on this firmware). On a factory unit the bench
   port keeps untagged VLAN 1 while every other port is built; a second
   management interface is added on VLAN 10 (`192.168.10.{1+unit}`); only then
   is the bench port swapped to VLAN 10 and the new address verified. The
   factory interfaces are then disabled. The factory VLAN 1 section is
   read-only on the device and stays, empty. If the swap fails partway, move
   the cable to any other copper port and re-run; no reset is needed.
6. Reads the configuration back twice from the management address and prints
   a PASS/FAIL list.

Every write compares the current value first, so a rerun changes only what
differs. `--stop-after` ends the run after a named stage. The label password
is not changed; production credentials are a separate step.

### Bench run — 2026-11-18

Echo Shores unit 2, serial `6012110497`, used `--unit 2 --site echoshores` and
received identity `th.echoshores.sw02` at `192.168.10.3`. Firmware updated from
10.1 to 10.4. Both configuration read-backs passed (22 checks).
