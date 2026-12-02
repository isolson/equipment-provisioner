# Vendor Hardware Notes

## Tachyon

Applies to Tachyon TNA radio devices and TNS switches. Confirm the model before
you select a firmware or configuration asset.


### Config request shape

[Read this topic](VENDOR_HARDWARE_NOTES--config-request-shape.md).

### Firmware 1.15.x config shape

[Read this topic](VENDOR_HARDWARE_NOTES--firmware-115x-config-shape.md).

### Firmware update and reboot

[Read this topic](VENDOR_HARDWARE_NOTES--firmware-update-and-reboot.md).

### Ping watchdog on an isolated bench

[Read this topic](VENDOR_HARDWARE_NOTES--ping-watchdog-on-an-isolated-bench.md).

### Bench validation record

For a Tachyon change, capture these results:

- Login succeeds after a cold boot.
- Both firmware banks report the expected version.
- Config POST returns a success response.
- Config readback confirms non-secret fields.
- Firmware update reboots the device and the handler reconnects.
- A watchdog test does not hide the provisioning result.
