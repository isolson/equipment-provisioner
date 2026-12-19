# Troubleshooting

## Provisioning Stuck / Never Completes

**Symptom:** Status shows a blue spinner indefinitely on one step.

**Firmware upload stuck:**
- Check if the device web UI is responsive: `curl --interface eth0.199X -sk https://169.254.1.1/`
- Large firmware files can take several minutes to upload over 100Mbps links
- The firmware reboot timeout is 180 seconds by default. Set `firmware.reboot_wait_timeout` in `config.yaml` when a device needs more time. The valid range is 60 to 600 seconds.

**Config apply stuck:**
- Cambium `config_import` is asynchronous — the provisioner polls until `applyFinished` is true
- Check logs: `journalctl -u provisioner-web -f | grep -i "config\|apply"`

**Tachyon config returns HTTP 400:**
- Tachyon requires the full config document under a `data` JSON key.
- A full export uses top-level `ethernet`, `network`, `services`, `system`, `version`, and `wireless` keys.
- An old export with `network.ethernet` is migrated by the handler before apply.
- Check [Vendor Hardware Notes](VENDOR_HARDWARE_NOTES.md) before you capture or replace a template.

**Tachyon login times out after config verification:**
- A successful verification must leave a usable session for firmware bank 2.
- The flow reuses that session. It does not force another login.
- A transport or busy-service failure uses the Tachyon bounded retry policy.
- An authentication failure stops immediately and requests credentials.
- Check the log `kind` value. Do not treat a transport timeout as bad credentials.

**Device rebooted unexpectedly:**
- Some devices (Tachyon) auto-reboot after firmware flash without explicit reboot command
- The provisioner handles this, but if the link drops for too long, it may time out
- Check the `firmware.reboot_wait_timeout` value in `config.yaml`
