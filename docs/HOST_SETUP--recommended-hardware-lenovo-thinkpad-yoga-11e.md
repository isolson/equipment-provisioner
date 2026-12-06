# Host Setup

## Recommended hardware: Lenovo ThinkPad Yoga 11e

The ThinkPad Yoga 11e is the canonical kiosk host:

- **x86_64** — required for MikroTik Netinstall (no ARM Netinstall binary exists)
- **Touchscreen** — Wacom AES, recognized as `Wacom HID 515F Pen/Finger/eraser` by libinput
- **Convertible** — auto-rotation via the lid accelerometer (`accel-display` iio device), wired up by `auto-rotate.service`
- **Quiet** — fanless, fits on a network rack
- **Cheap** — used units are widely available

Other x86 hardware works too (Dell OptiPlex 3050, Wyse 5070, HP EliteDesk 800 G2), but you give up touchscreen and rotation. The auto-rotate daemon is inert on hardware without an `accel-display` sensor — it exits 0 cleanly and the systemd unit stays dormant.
