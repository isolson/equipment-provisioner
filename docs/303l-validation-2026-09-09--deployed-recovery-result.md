# TNA-303L-65 bench validation — 2026-09-09

## Deployed recovery result

Scoped changes were installed with per-file backups and hash records under the
private live evidence directory. The service health endpoint returned HTTP 200.
The ordinary automatic recovery run passed login, firmware steps, config upload,
config verification, and secrets. Independent device readback then confirmed:

- Both banks are at 1.15.1 rev 8541; bank 1 is active.
- All four station profiles are present and use the intended host key.
- The SNMP setting matches the intended host value.

The device was then reset using the empty-body `POST /cgi.lua/reset` recorded at
entry 64 of `303L-resetconfigprovision1.15.har`. The service is kept stopped while
the factory baseline is captured, then started to run automatic provisioning.
The first factory run passed config upload/readback but failed on the subsequent
secrets POST with curl return code 7 (connection refused). The final revision
prepares both the station passphrases and SNMP community in the initial config
POST. The later secrets phase reads the device and skips a redundant POST when
all intended values already match. This avoids the second write while the
Tachyon web service may still be reloading.

The second factory run exposed another one-shot read in final config
verification. The deployed handler now uses bounded config-read recovery for
template merging, apply verification, final verification, and secret verification.
If a partial template cannot be merged with live config, it fails closed instead
of posting that incomplete template by itself.
