# Capture summary: ePMP 4616: upgrade 5.11.0 to 5.11.1, export, hand configuration in the UI, export (2026-09-02)

## What the capture did

- Unit: ePMP 4616 (SKU 53560) at 169.254.1.1, cabled to a laptop, running 5.11.0 with a non-default admin password already set.
- Firmware 5.11.1 uploaded with upload_sw_image_local, triggered with upgrade_sw_image_local (type=device), polled with get_upgrade_status, then reboot. Confirms the explicit endpoint on an AX radio running 5.11.0.
- config_export after the upgrade with the configuration still at factory values (management VLAN off, no cnMaestro URL, scan mask 3): this is the no-config backup. No reset_to_def appears in this capture.
- The technician then configured the unit by hand: set_account_params (installer user, admin password), set_param (management VLAN 12, cnMaestro URL and agent, SNMP communities, syslog server, device name, SNR threshold, WPA key), set_param (scan mask 3, 20/40 MHz, raised to 51, 20/40/80/160), set_param (agent enable), then reboot.
- config_export after the hand configuration: the hand-configured export. It is not a baseline witness: NTP mode and servers and the syslog mask stay at factory values, which the provisioner baseline sets. It shows why hand provisioning drifts.
- After the upgrade the banks read 5.11.1 and 5.11.0.
