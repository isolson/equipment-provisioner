# Handler Development Guide

## Adding a New Vendor

### 6. Testing

- [ ] Device detection works (factory-default state)
- [ ] Boot-ping finds the device after power-on
- [ ] Login with default credentials succeeds
- [ ] `get_info()` returns model, serial, firmware, MAC
- [ ] `get_firmware_banks()` returns correct bank info (if dual-bank)
- [ ] Firmware upload and update works
- [ ] Reboot and reconnection works
- [ ] Config apply works
- [ ] Config verify works (or is correctly skipped with `config_after_all_firmware`)
- [ ] Full provisioning flow completes end-to-end
- [ ] UI shows all steps correctly (check activity log modal)
