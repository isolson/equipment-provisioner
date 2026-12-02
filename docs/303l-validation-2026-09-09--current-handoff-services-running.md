# TNA-303L-65 bench validation — 2026-09-09

## Current handoff: services running

`provisioner-web` and `kiosk-watchdog` are active. Chromium is running, the
dashboard returns HTTP 200, and display wake was issued. Port 4 completed
factory run 5 successfully. Keep normal kiosk operation restored after testing.

The earlier `verify-cold-boot.py` check is historical: its complete factory-user
preservation assertion predates root-password application. Future persistence
checks must compare non-password account fields and independently authenticate
with the standard root credential. Capture persistence before automatic
reapplication can mask lost settings.

An initial diagnostic accidentally included the radio's MAC address and serial
in tool output. No secret values were printed. Subsequent diagnostic output was
filtered; raw captures and detailed logs remain in private storage.
