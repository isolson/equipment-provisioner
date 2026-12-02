# TNA-303L-65 bench validation — 2026-09-09

## Root credential correction and kiosk recovery

The operator clarified that a fresh root login accepted factory credentials,
then set a temporary bench password. This was not passwordless access. They
reported that everything else looked correct. The earlier 138-field checks
and account-preservation comparison did not verify a deployment root password;
Wi-Fi and SNMP secret success does not cover management authentication.

Inspection found an empty primary host Tachyon password setting and a populated
separate tagged root credential. The handler's pending secret path covered
Wi-Fi and SNMP, not root. Its old password-change fallback also targeted
`system.auth` instead of the observed `system.users` list.

The scoped correction requires a non-default root target from the original host
credential or saved tagged root credential. Login fallback cannot overwrite the
deployment target. The secret phase now includes root password application and
fresh-session authenticated config access. Missing targets, failed writes, and
failed verification block success. Captured config POSTs use MD5-crypt hashes;
the handler generates the device-required representation using OpenSSL stdin,
without placing credentials or hashes in command arguments or logs. It changes
only the root password field and preserves other account fields.

Independent live repair verified that the standard password works, factory and
empty logins are explicitly rejected as authentication failures, and all
non-root-password config fields are unchanged. Factory run 4 subsequently
failed the immediate root-authentication check; this is retained as failed
process evidence. The revised password path waits for exact hash readback and
the authentication reload before the final fresh login.

Factory run 5 started from a captured baseline with zero station profiles and
successful factory login, with automatic provisioning stopped until capture.
Every automatic step then passed. `factory-5-review-summary.json` independently
confirms all 138 baseline fields, all four profile keys, SNMP, preserved
non-password account fields, successful standard-root login/config access, and
explicit authentication rejection of factory and empty passwords. Successful
standard logins between negative probes prevent consecutive failed attempts.
Raw config, port state, reset responses, and service log remain private.

The final source passed 900 full-suite tests with four skips and the same
pre-existing Cambium expectation failure. The final focused root/recovery set
passed 21 tests, including an additional regression that refuses success when
the new password hash never appears on readback. Python 3.9 syntax passed.
The final deployment is recorded in `root-password-settle-deployment.json`.
OpenSSL is already installed on the host and is used by the password path.

The kiosk issue was traced to stopped `provisioner-web` and `kiosk-watchdog`
services. The watchdog requires the web service, so pausing provisioning also
stopped the browser watchdog. Starting both restored Chromium, dashboard HTTP
200, and display wake. Further service pauses during factory evidence capture
also interrupt the dashboard; restore both units after the bench run.
