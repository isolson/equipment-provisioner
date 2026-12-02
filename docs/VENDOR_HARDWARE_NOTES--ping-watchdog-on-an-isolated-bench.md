# Vendor Hardware Notes

## Tachyon

### Ping watchdog on an isolated bench

Tachyon exports include `services.ping_watchdog`. The watchdog can reboot a
device when its configured targets stay unreachable. An isolated bench can
trigger this condition even when the device and provisioner work correctly.

Separate these two symptoms:

- A repeating reboot and login cycle points to the device watchdog or another
  reboot cause.
- HTTP 400 from `/cgi.lua/config` points to the request or config shape.

Check the watchdog state and the device log before you treat a reboot as a
provisioning failure. Do not copy target addresses from one device export to
another device.
