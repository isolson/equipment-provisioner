# Handler Development Guide

## UI Display Requirements

### Port Card

Each port card shows two zones:

1. **Identity line** (top) — vendor tag, model name, port number, link speed.
   Only appears when a device is detected.
2. **Status center** (fills the card) — large icon + text showing current state:
   - `NO LINK` (gray) — no cable / no device
   - `DETECTING` (amber spinner) — waiting for device
   - `READY` (green check) — device detected, tap to provision
   - `LOGGING IN`, `CHECKING FIRMWARE`, or `APPLYING CONFIG` (blue spinner) — active step with a `Step N of M` subtitle
   - `COMPLETE` (green check) — all steps passed
   - `FAILED` (red X) — error with truncated message
   - `NEEDS CREDENTIALS` (red alert) — tap to enter password
   - `LOGIN FAILED: RESET MAY RESOLVE` (amber alert) — the device refused
     every login. The detail line is the reset action for the model. A
     caution line tells the operator to reset only with a saved export and
     approval. The kiosk retries after the reset reboots the device.

### Modal (tap a card)

Opens an activity log view with:

**Device summary** (top grid):
- MAC Address, Serial, IP, Link Speed
- FW Bank 1 and FW Bank 2 with version and active indicator

**Activity log** — timestamped entries from the validation plan for the run.

The backend derives the standard plan from handler capabilities and the selected work. It omits validations that do not apply.

Vendor-specific flows can publish additional validations. For example, MikroTik Netinstall publishes ZTP, WiFi, phone-home, registration, and ship-ready validations.

Standard provisioning uses these validation keys:

| Step | Checklist Key | Detail Shown |
|------|---------------|--------------|
| Login | `login` | MAC address |
| Model | `model_confirmed` | Model name string |
| FW Check | `firmware_banks` | "bank1_ver / bank2_ver (bank N)" |
| FW Bank 1 | `firmware_update_1` | Firmware version |
| Config | `config_upload` | — |
| FW Bank 2 | `firmware_update_2` | Firmware version |
| Reboot | `reboot` | — |
| Verify | `verify` | — |

Each entry shows a state indicator: ✓ success (green), ✗ error (red), ● loading (blue pulse), ○ pending (gray), — skipped (gray strikethrough).

Steps not yet logged but visible in the checklist appear without timestamps.
The current active step (matching `port.current_step`) shows with a blue loading indicator and highlighted background.

**Footer:**
- During provisioning: "Close" button only
- After completion/failure: "Retry" + "Close" buttons. Retry opens the provision options modal to restart from the beginning.
