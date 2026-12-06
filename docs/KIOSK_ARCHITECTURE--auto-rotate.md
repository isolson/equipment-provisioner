# Kiosk Architecture

## Auto-rotate

`auto-rotate.py` reads the lid accelerometer (sysfs `/sys/bus/iio/devices/iio:device*` where `label` is `accel-display`), applies the kernel-reported mount matrix, classifies orientation from gravity direction with hysteresis (1 s settle), and runs:

```bash
xrandr --output eDP-1 --rotate {normal,left,right,inverted}
xinput set-prop "Wacom HID 515F Pen stylus" "Coordinate Transformation Matrix" <...>
xinput set-prop "Wacom HID 515F Finger touch" "Coordinate Transformation Matrix" <...>
xinput set-prop "Wacom HID 515F Pen eraser" "Coordinate Transformation Matrix" <...>
```

If `xrandr` fails at startup (X not yet ready), the daemon backs off and retries on the next poll.

### Manual smoke tests

Most of the kiosk stack is system-dependent and not unit-testable. After a kiosk image build:

- [ ] `systemctl status auto-rotate.service` — service active, log shows `lid=/sys/bus/iio/devices/iio:deviceN`
- [ ] Rotate the device through all four orientations. Display + touch follow the sensor (tap something to confirm touch is aligned, not 90° off).
- [ ] Idle the kiosk for 2 min — screen blanks. Wait 5 min — screen fully off. Touch — wakes.
- [ ] On a non-Yoga host (or with the lid sensor masked), `auto-rotate.service` exits 0 cleanly and stays inactive instead of restart-looping.
- [ ] With chromium running, kill it (`pkill chromium`). `kiosk-watchdog` should respawn it within ~10 s and wake the screen if it was off.
- [ ] Plug in a device while the screen is off (5+ min idle). The screen wakes and the device-detect card appears.
- [ ] Plug a device into a port. After ~10 min of no touch input, the screen is still on. Unplug — the screen blanks normally on the next DPMS cycle (≤7 min later).
