# Handler Development Guide

## Handler Properties (Provisioning Behavior Flags)

BaseHandler defines properties that control the provisioning flow. Override them in your handler to change behavior for your device type. **Only override what you need** — defaults are designed for the common case.

| Property | Default | Effect When True |
|----------|---------|-----------------|
| `supports_dual_bank` | `False` | Enables bank 2 firmware update after bank 1 |
| `supports_password_change` | `False` | Enables password change phase before firmware |
| `update_triggers_reboot` | `False` | Skips explicit `reboot()` call after `update_firmware()` — device reboots itself |
| `verify_active_bank` | `= update_triggers_reboot` | FW verification checks the active bank (not hardcoded bank1). Use when device installs to inactive bank then activates it |
| `fw2_skips_reboot` | `False` | Bank 2 update writes to inactive bank without activating. No reboot after FW2. Preserves auto-discovered state (azimuth, location) |
| `config_after_all_firmware` | `False` | Moves config apply to AFTER all firmware updates and skips config verification. Use when config changes the management network (VLAN, DHCP), making the device unreachable for further operations |


### Class-Level Traits (consulted before instantiation)

[Read this topic](HANDLER_DEVELOPMENT--class-level-traits-consulted-before-instantiation.md).

### PTP family certification

[Read this topic](HANDLER_DEVELOPMENT--ptp-family-certification.md).

### Property Combinations by Vendor

[Read this topic](HANDLER_DEVELOPMENT--property-combinations-by-vendor.md).

### When `config_after_all_firmware` Is True

[Read this topic](HANDLER_DEVELOPMENT--when-configafterallfirmware-is-true.md).

### Post-Config Link Loss (the "unreachable after config" pattern)

[Read this topic](HANDLER_DEVELOPMENT--post-config-link-loss-the-unreachable-after-config-pattern.md).

### When `fw2_skips_reboot` Is True

Bank 2 firmware is written but NOT activated. The device stays on its current bank. This is used when the device has auto-discovered state (e.g., Tarana azimuth/location) that would be lost on bank switch. Both banks end up with the same firmware, but the device doesn't reboot after FW2.
