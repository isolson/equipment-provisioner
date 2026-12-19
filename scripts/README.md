# Scripts

This page links to the detailed topics.

Setup and installation scripts for the provisioner system. All scripts require root.


## setup.sh (recommended)

[Read this topic](README--setupsh-recommended.md).

## bootstrap.sh

Curl one-liner target. Installs `git`, clones the repo to `/opt/provisioner`, and runs `setup.sh`.


## install.sh

[Read this topic](README--installsh.md).

## setup_network.sh

[Read this topic](README--setupnetworksh.md).

## setup_switch.sh

Use `setup_switch.sh --config <path>` to select a custom RouterOS script. See [the setup_switch.sh instructions](README--setupswitchsh.md) for the full command and safety rules.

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

Both tracked service units exclude `CAP_SYS_ADMIN`. Keep kiosk provisioning
disabled until the operator provides a runtime that can create network
namespaces. Each run creates its own namespace and macvlan. The handler
saves backups under `/var/lib/provisioner/bench-evidence/tsw202-backups/`
because the services mount the home directories read-only.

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
