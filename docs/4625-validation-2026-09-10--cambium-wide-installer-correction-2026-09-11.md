# Force 4625 bench validation — 2026-09-10

## Expanded acceptance on the returned unit — 2026-09-11

### Cambium-wide installer correction (2026-09-11)

The handler now requires the deployment installer password for every Cambium
model and applies it atomically with account enablement. Successful provisioning
requires a fresh installer login as well as the existing standard-admin proof.
The first-boot path also keeps crash reporting disabled and rejects application
failures even when the HTTP request succeeds.

Live application and fresh installer/admin login succeeded on Force 300-25
(port 3), ePMP 4625 (port 4), Force 300-19 (port 5), and ePMP 4518 (port 6).
The 300-19 initially missed seven policy fields: NTP mode and two servers,
syslog destination and mask, management-agent URL, and crash-reporting disable.
`set_param` did not apply those changes. The documented `config_import` path
accepted them, and readback then matched all 33 baseline fields. The other
three devices already matched all 33. This is configuration/account acceptance;
it does not establish AP traffic, upstream management VLAN reachability, or
firmware-transfer reliability on port 5.

Validation: 1,000 automated tests passed, 5 skipped on host Python 3.13;
changed Python files also parse under Python 3.9 grammar. Private deployment
backups and sanitized live results are under
`cambium/installer-standard-2026-09-11/` on the provisioner. Runtime changes
were scoped to the handler, credential schema/forwarding, and the private
Cambium fleet credential. The older bench has no credentials-page stack yet;
that page/API addition is delivered with PR 168.

After toggling PoE off for ten seconds and restoring each original mode, all
four radios again passed 33 baseline checks and fresh installer/admin logins.
The group link-down assertion did not pass: ports 3 and 5 report no switch
PoE load (`waiting-for-load`), so their external supplies still need cycling
for cold-start acceptance. Ports 4 and 6 report switch-powered loads.
