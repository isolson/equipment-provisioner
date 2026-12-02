# Handler Development Guide

## Handler Properties (Provisioning Behavior Flags)

### Post-Config Link Loss (the "unreachable after config" pattern)

When `config_after_all_firmware` is true, the device typically becomes unreachable after config apply (e.g., it moves to a different VLAN or switches to DHCP). This triggers a chain of events that multiple layers must handle correctly:

1. **Config apply succeeds** — the API call returns success before the device applies network changes
2. **Internal read-back fails** — `apply_config()` may attempt a read-back verification that times out (this is caught and logged as a warning, not an error)
3. **Link drops** — the device's network change causes a physical link flap or the device stops responding on the provisioning VLAN
4. **Port manager preserves result** — `_clear_port_state_on_disconnect()` checks if we're in the 3-minute post-provisioning grace period. If so, it clears device/link state (needed for re-detection) but preserves `last_result`, `checklist`, and `provision_attempted`
5. **UI shows "COMPLETE"** — `getCardState()` and `getStatusCenterInfo()` check `last_result` before `link_up`, so the completion state survives link-down

**If you modify any of these layers, test with a device that changes networks after config.** A common regression is checking `link_up` or `device_detected` before `last_result` in UI code, which causes the card to show "NO LINK" instead of "COMPLETE".
