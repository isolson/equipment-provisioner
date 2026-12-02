# Vendor Hardware Notes

## Tachyon

### Firmware update and reboot

Tachyon devices use two firmware banks. The handler uploads firmware with
`PUT /cgi.lua/update`, then starts the update with `POST /cgi.lua/update`.

The device reboots after the update. The handler waits for link recovery, logs
in again, and checks the active bank. Do not send an extra reboot command after
the update.

A successful config POST can restart the device web service. The first config
readback can fail while the service returns. The handler retries the readback
and refreshes the session before it reports a config failure.

The 2026-09-01 TNA-303L-65 bench test showed this timing. The config POST
returned HTTP 200. The first readback failed during service restart. A later
readback passed after the device returned.
