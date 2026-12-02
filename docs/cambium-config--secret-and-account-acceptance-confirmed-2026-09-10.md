# Cambium ePMP Config API Reference

## Secret and account acceptance — confirmed 2026-09-10

Provisioning must verify Wi-Fi, SNMP read-only, SNMP read-write, and a fresh
standard-admin login separately. A config-import pass is insufficient.

- `snmpReadOnlyCommunity` and `snmpReadWriteCommunity` are separate host-managed
  secrets. The 4518 rejected a partial secret update because its factory RW
  community was shorter than eight characters. Supply the intended RW value;
  do not reuse the RO value or weaken validation. The new host credential field
  is `credentials.cambium.snmp_write_community`.
- Read current values first. When all secrets and standard login already match,
  skip the write. The Force 300-25 already had correct values when the old
  unconditional write reported failure.
- Account changes after initial setup use confirmed
  `POST /cgi-bin/luci/;stok=…/admin/set_account_params`, with form fields
  `changed_elements` (JSON containing `device_props.admin_password`) and
  `debug=true`. Unlike the regular settings request, this captured account
  request has no `template_props` section. Require successful application and
  fresh authenticated config access before reporting success.
- Evidence: entry 289 of `cambium4518.upgraderesetconfig.har`, plus a successful
  live 4518 request and fresh-login check. The supplied 300-25 HAR also records
  this endpoint. `admin_password` in ordinary `set_param` did not change the
  live 4518's login during this investigation.
- Confirmed reset sequence: `reset_to_def` with `mask=1&debug=true`, then `reboot`
  with `debug=true`. Capture the resulting baseline before automatic apply.
  Both uploaded Cambium HARs record `reset_to_def` with mask 1. Allow for a long
  boot; check known addresses and protocols before diagnosing a lockout.
- Keep authenticated URLs and form secrets out of process arguments and logs.
  The corrected secret-write, readback, and logout paths use curl stdin config.

If session exhaustion is confirmed, power-cycle only the verified device PoE
port after excluding an active firmware write. Preserve and restore its exact
prior PoE mode; never cycle the trunk or unrelated ports.
