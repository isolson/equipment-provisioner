# Cambium ePMP Config API Reference

## Field deployment exports

Use the `/files` upload type **Field deployment export** for a complete
Cambium export. Select the model family, firmware, and role. The selected role
is authoritative; the provisioner does not infer AP or SM from an SSID or
model string. An export whose radio role fields do not match the selected
role is refused, so an AP export can never become an SM baseline.

The upload stores the exact original in private runtime storage. It activates
a reduced copy in the family tree, for example
`configs/templates/cambium/ePMP-4K/5.11.1/SM/default.json`. The runtime-only
shared profile is retired: git and CI could not lint it.

The reduced copy keeps only the fields the field ownership contract lets a
profile own (`docs/PROVISIONING_NORTH_STAR.md`). Secrets, device defaults,
unit identity, and captured addresses are dropped. The API refuses an upload
that still breaks the contract and names the fields, never the values.

The SM baseline (fleet policy, verified exact on read-back):

| Policy | Value |
|---|---|
| Management VLAN | Enabled, VLAN 12 |
| Management address | DHCP |
| DNS | From DHCP |
| NTP | `time.google.com`, `time.cloudflare.com` |
| Syslog | 100.126.15.28, UDP 514, mask 31 |
| cnMaestro | `cnmaestro.infra.treehouse.mn`, agent on, zero touch on |
| SNMP | Protocol version 1, remote access on; community via the secret path |
| SSH / Telnet | SSH on, Telnet off |
| Country | US |
| Scan mask (per family) | Bits: 1 = 20 MHz, 2 = 40, 16 = 80, 32 = 160. ePMP-4K `51` (20/40/80/160), ePMP-3K `19` (20/40/80). Factory is `3` (20 and 40 only), which cannot follow an 80 MHz access point. |

The SM radio role (verified exact on read-back):

| Field | SM | AP | PTP-A | PTP-B |
|---|---|---|---|---|
| `wirelessInterfaceMode` | `2` | `1` | `1` | `2` |
| `wirelessInterfacePTPMode` | `1` | `0` | `1` | `1` |
| `wirelessInterfaceProtocolMode` | `1` | `1` | `3` | `3` |

Every value traces to a known-good export fixture under
`bench-evidence/cambium/` (`tests/test_cambium_evidence.py`). A change starts
with a new fixture. The handler holds the same values in `SM_FLEET_POLICY` and
`SM_ROLE_VALUES`.

Device defaults are never written and never verified as exact values:
`wirelessInterfaceTDDAntennaGain` (integrated radios), `systemConfigMinAntGain`,
`cambiumGPSConfigPrioritizeUSB`, and `wirelessInterface2PTPMode`. The
fixtures show these vary per unit (gain 18 on 4518, 16 on 4616, 25 on 4625;
GPS USB 1 or 0).

Site identity and RF (SSID, hostname, device name, center frequency, TX power,
TDD frame and ratio, preferred AP list) belong to the AP and PTP workflow.
They never appear in the SM baseline.

Secrets (admin password, `wirelessInterfaceEncryptionKey`, SNMP community,
RADIUS) never appear in a template. The handler writes them through
`apply_secrets()` from the host credentials after the config step. Presence
is verified, never the value.

Full exports always use native `config_import` with `skipIllegal=1`. They
never use `set_param`. The export is imported as-is; there is no per-model
projection of device defaults.

Antenna gain: standard SM provisioning never writes gain. Integrated radios
are never written. During AP or PTP setup a connectorized radio (ePMP 4600C)
requires an explicit operator value; there is no default.
