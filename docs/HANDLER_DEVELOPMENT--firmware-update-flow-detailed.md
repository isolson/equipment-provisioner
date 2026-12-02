# Handler Development Guide

## Firmware Update Flow (Detailed)

### Default Order (most devices)

Config is applied between FW1 and FW2 so the device runs new firmware + new config, and the provisioner can verify config was applied before moving on.

```
BANK 1 → reboot → verify → CONFIG → verify config → BANK 2 → reboot → verify
```

### config_after_all_firmware Order (e.g., Tachyon TNS switches)

Config is applied last because it changes the management network (VLAN, DHCP mode), making the device unreachable. Config verification is skipped — the UI shows it as "skipped" with explanation.

```
BANK 1 → reboot → verify → BANK 2 → reboot → verify → CONFIG (no verify)
```

### Dual-Bank Firmware Detail

```
┌─────────────────────────────────────────────────────┐
│           Dual-Bank Firmware Update                  │
├─────────────────────────────────────────────────────┤
│                                                     │
│  ┌─── BANK 1 ───┐                                   │
│  │ upload_firmware(path)                            │
│  │ update_firmware(bank=1)                          │
│  │ reboot() [or auto-reboot]                        │
│  │ wait_for_reboot() ◄── Port may go offline here   │
│  │ refresh_connection()                             │
│  │ verify: get_firmware_version() == expected       │
│  └──────────────┘                                   │
│         │                                           │
│    ┌────┴────────────────────────────────────────┐   │
│    │  IF !config_after_all_firmware:             │   │
│    │  ┌─── CONFIG ───┐                           │   │
│    │  │ apply_config() + verify_config()         │   │
│    │  └──────────────┘                           │   │
│    └─────────────────────────────────────────────┘   │
│         │                                           │
│         ▼                                           │
│  ┌─── BANK 2 ───┐                                   │
│  │ upload_firmware(path)                            │
│  │ update_firmware(bank=2)                          │
│  │ reboot() [unless fw2_skips_reboot]               │
│  │ wait_for_reboot()                                │
│  │ refresh_connection()                             │
│  │ verify: both banks now have same version         │
│  └──────────────┘                                   │
│         │                                           │
│    ┌────┴────────────────────────────────────────┐   │
│    │  IF config_after_all_firmware:              │   │
│    │  ┌─── CONFIG (final) ───┐                   │   │
│    │  │ apply_config() — no verify_config()      │   │
│    │  │ Device may leave provisioning network    │   │
│    │  └──────────────────────┘                   │   │
│    └─────────────────────────────────────────────┘   │
│                                                     │
└─────────────────────────────────────────────────────┘
```

### Port Offline During Firmware

When firmware is uploaded/applied, the device may:
- Briefly go offline during flash write
- Reboot automatically after update
- Cause port link to drop

**Important:** The provisioner should:
1. Track device by MAC address (not just port)
2. Not restart provisioning flow if link drops temporarily
3. Use `wait_for_reboot()` to handle expected downtime

### Firmware Version Comparison

Before updating, compare current vs available:

```python
# In main.py provisioning flow
if firmware_manager.needs_update(device_type, current_version, model):
    # Proceed with firmware update
    firmware_path = firmware_info.path
else:
    # Skip firmware, just do config
    firmware_path = None
```
