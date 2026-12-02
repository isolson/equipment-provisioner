# Uploaded evidence intake — 2026-09-09

## Management VLAN evidence

The 303L exports with explicit flags have `eth0=true`, `wlan0` VAP 0 `true`,
and `wlan1` VAP 0 `false`. Preserve this device-authored combination; setting
every wireless flag to true or every flag to false would discard its meaning.
The older TNA-301 export and the newest supplied 303L export omit these flags.
This supports treating legacy export migration separately from the provisioner
normalization regression documented in commit `1d8f5eb`.

The reset HAR config response at entry 108 (`2026-09-02T20:44:21`, as recorded
in the HAR) is JSON-equal to `config.json` inside the 15:44:32 archive. The
archive was parsed in memory without extracting arbitrary archive paths.
This establishes a capture/export link, not a successful automatic provisioning
transition. A post-apply VLAN 12 DHCP/reachability check and power cycle remain
necessary before validation.
