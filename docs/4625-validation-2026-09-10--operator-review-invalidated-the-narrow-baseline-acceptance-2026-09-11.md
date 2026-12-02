# Force 4625 bench validation — 2026-09-10

## Operator review invalidated the narrow baseline acceptance — 2026-09-11

The operator found EAP-TTLS still enabled alongside WPA2, management VLAN 12
priority needing correction to 0, and anonymous reporting needing disablement.
The earlier 25-field check and WPA-key match did not cover these selectors.
They must not be cited as proof of complete security/baseline acceptance.
The unit was no longer detected on bench port 4 during this audit, so its
operator-corrected configuration has not yet been independently read back.

The captured 5.11.1 UI defines `wirelessSecurityMethod` as an inverted bitmask:
open is bit 0, WPA2 bit 1, EAP-TTLS bit 2. WPA2 only is **5**, not 1 (which
leaves WPA2 and EAP-TTLS available). `wirelessInterfaceEncryption=2` selects
AES-256; it does not select WPA2-only authentication. Management VLAN priority
is `mgmtVLANVP=0`. The UI's Share Anonymous Crash Reports control is
`crashReporterEnable=0` when disabled.

A dated policy witness records these corrections without rewriting historical
captures: `bench-evidence/cambium/policy-correction-2026-09-11.json`. Historical
4518 captures use authentication mask 5 but reporting 1; 4616/300 captures use
mask 1 but reporting 0. This disagreement is why process captures cannot each
be treated as a complete current standard.

Both tracked SM templates also omitted four fields already declared in the
handler's fleet contract: `mgmtIFEnable=0`, `networkBridgeIPAddressMode=2`,
`mgmtIFIPAddressMode=2`, and `syslogServerTypeFirst=1`. The first disables the
separate management interface; the two address-mode settings select DHCP; the
last selects the standard syslog transport. The template-driven verification
set omitted them too. Templates now include the complete declared policy,
and tests require that completeness plus readback detection of selector drift.

The firmware result stands. Full corrected-baseline, power-cycle and RF/VLAN
acceptance must be repeated against the expanded policy; the earlier partial
acceptance is superseded for those settings.
