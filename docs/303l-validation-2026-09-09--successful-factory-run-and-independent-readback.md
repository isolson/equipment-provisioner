# TNA-303L-65 bench validation — 2026-09-09

## Successful factory run and independent readback

The third reset baseline had zero station profiles and management VLAN disabled.
It was exported before the service was started. The resulting automatic run
passed every configured provisioning step. It exercised two bounded read retries
and skipped the redundant secrets POST after matching device readback.

Independent readback at `2026-09-09T21:29:38Z` confirmed:

- All 138 baseline expectations match; zero mismatched fields.
- Both firmware banks are 1.15.1 rev 8541, with bank 1 active.
- Four station profiles are present; all keys match the host credential.
- SNMP matches the host credential.
- Management VLAN 12 is enabled; wired/station/secondary-radio flags are
  `true` / `true` / `false` respectively.
- Factory device accounts were preserved.
- The status response reports zero wireless peers. AP association and management
  VLAN DHCP/reachability are not validated by this result.

This proves automatic configuration from a factory reset on 1.15.1. The final
code has not yet been tested through one uninterrupted factory-1.12-to-1.15
upgrade run. Earlier firmware transitions are separate process evidence.

Exact deployed artifact SHA-256 values:

| Artifact | SHA-256 |
| --- | --- |
| Tachyon handler (final root correction) | `f76618452ad1f2b6d50a3117a7c2d9473ffdee29344ac8bccc641e336778fd9c` |
| Ownership module | `d1a9f6fe61b6b69e498912779efedd8b6dd40a06183c91b3bdc953e506890c61` |
| 303L SM template | `e97b175ee06310369560818ee013b492e80f157ec65cdb781a299d6f27509dc2` |
