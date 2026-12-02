# Cambium bench validation — 2026-09-10

## Findings and corrections

The 300-25 already had the intended Wi-Fi and SNMP read-only values. The old
unconditional secret write reported failure. The corrected path reads first
and skips an unnecessary write only when intended values and standard-admin
login have been verified.

The 4518 retained factory admin access and factory SNMP communities. Its settings
API rejected the secret update because the SNMP read-write community was shorter
than eight characters. Added a separate `snmp_write_community` credential field
and kept RO/RW distinct. The standard RW value in the supplied known-good 4518
HAR matches the live 300-25; it was migrated privately into the host config.
The main process must forward this field into handler credentials, and the
handler must preserve it when login fallback replaces authentication candidates.
A regression exercises the actual main setup-to-handler handoff.

General `set_param` updated Wi-Fi/SNMP but did not change the live 4518 admin
password. The supplied HAR records `set_account_params` for account changes
(entry 289); a live request returned success and fresh standard-admin login
worked. The handler now uses that confirmed endpoint and requires fresh
login/config access. Secrets stay outside templates. Both SNMP communities are
classified secret-owned. Readback, settings writes, and logout send authenticated
URLs via curl stdin config rather than process arguments.

Manual repair/readback passed on both units: Wi-Fi, SNMP RO, SNMP RW, and standard
admin access. This is recovery evidence, not factory qualification.
