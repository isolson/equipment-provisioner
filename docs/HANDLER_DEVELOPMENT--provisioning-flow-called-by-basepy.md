# Handler Development Guide

## Provisioning Flow (called by base.py)

The `provision()` method in `base.py` orchestrates the full flow. The order of config vs FW2 depends on the `config_after_all_firmware` property.

```
┌─────────────────────────────────────────────────────┐
│              provision() in base.py                  │
├─────────────────────────────────────────────────────┤
│  1. ensure_connected()                              │
│     └─ notify("login", success, error)              │
│                                                     │
│  2. get_info()                                      │
│     └─ notify("model_confirmed", True, model_name)  │
│     └─ notify("device_info", True, "mac:XX|serial:YY") │
│                                                     │
│  3. get_firmware_banks() (if supported)             │
│     └─ notify("firmware_banks", True, "bank1:X|bank2:Y|active:Z") │
│                                                     │
│  ══════════════ BANK 1 FIRMWARE ═══════════════════ │
│                                                     │
│  4. upload_firmware() → update_firmware(bank=1)     │
│     └─ reboot() (or auto-reboot if update_triggers_reboot) │
│     └─ wait_for_reboot() → refresh session → verify│
│     └─ notify("firmware_update_1", success, version)│
│                                                     │
│  ══════════════ CONFIG vs FW2 ORDERING ════════════ │
│                                                     │
│  IF config_after_all_firmware = False (DEFAULT):    │
│  ┌──────────────────────────────────────────────┐   │
│  │  5. Config Apply → Config Verify             │   │
│  │  6. Reuse session → Bank 2 FW → Verify       │   │
│  └──────────────────────────────────────────────┘   │
│                                                     │
│  IF config_after_all_firmware = True:               │
│  ┌──────────────────────────────────────────────┐   │
│  │  5. Bank 2 FW → Reboot → Verify             │   │
│  │  6. Config Apply (verify SKIPPED)            │   │
│  │     Device may become unreachable here       │   │
│  └──────────────────────────────────────────────┘   │
│                                                     │
│  ══════════════ COMPLETION ════════════════════════ │
│                                                     │
│  7. Final verification                              │
│     └─ notify("verify", True, firmware_version)     │
│                                                     │
└─────────────────────────────────────────────────────┘
```

**CRITICAL:** Every `notify()` call triggers a WebSocket broadcast to the UI.
This is handled in `main.py`'s `on_checklist_progress` callback which:
1. Updates `port_manager.update_checklist()`
2. Broadcasts via `notify_port_change()` → WebSocket → UI refresh
