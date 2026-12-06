# Kiosk Architecture

## Display sleep/wake

The kiosk image uses **native X DPMS** for idle handling, set in the openbox autostart:

```
xset s 120 120          # screensaver blanks after 2 min
xset +dpms              # enable DPMS
xset dpms 120 120 300   # standby/suspend 2 min, full off 5 min
```

Touch / keyboard / mouse input wakes the screen naturally via libinput.

### Wake on device connect

When the provisioner detects a device plug event (`provisioner/main.py` callbacks), it calls `DisplayController.wake()` (`provisioner/display.py`), which shells:

```bash
sudo -n -u kiosk env DISPLAY=:0 xset dpms force on
sudo -n -u kiosk env DISPLAY=:0 xset s reset
```

This requires `CAP_SETUID` + `CAP_SETGID` in the systemd unit — see [systemd capabilities](HOST_SETUP--systemd-capabilities.md).

### Keep awake while devices are present

X DPMS only counts touch/keyboard/mouse as activity — a plugged-in device on its own doesn't reset the idle timer. To prevent the screen from blanking on a busy bench, `provisioner/main.py` runs a 60-second heartbeat loop (`_keep_display_awake_while_active`) that inspects `port_manager.port_states` and calls `DisplayController.keep_awake()` whenever any port has `link_up` or `device_detected`. `keep_awake()` shells:

```bash
sudo -n -u kiosk env DISPLAY=:0 xset s reset
```

which resets the screensaver counter; DPMS shares that timer in modern X, so the standby/suspend/off countdown is pushed back too. Idempotent, silent at INFO. When all ports are empty, the loop is a no-op and native X DPMS handles idle normally.

### Why not the JS idle path?

The kiosk UI has a JS-based "no devices on any port for N seconds → POST /api/display/sleep" timer. It's disabled by default (`config.yaml` `display.sleep_timeout: 0`) because it doesn't track user input — staring at the dashboard for 5 minutes would still trigger sleep. Native X DPMS handles user activity correctly.

Set `sleep_timeout: 300` if you want both behaviors (e.g. an unattended cabinet where you want the screen off whenever no devices are present, independent of touch).
