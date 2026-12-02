# TNA-303L-65 customer-network PTP reference (2026-09-27)

This page links to the detailed topics.

This is the target config for customer-network PTP setup on a TNA-303L-65. It comes from one export of a working link radio. `known-good.structure.json` holds the redacted values. This page lists the settings that make the radio a PTP link, and it names where each secret must come from. No secret or site identity value is in this record.

The export covers one side of the link: the radio that runs the access point (side A). The station side is not captured.


## Link

[Read this topic](ptp-reference--link.md).

## Network

[Read this topic](ptp-reference--network.md).

## Secrets and identity

[Read this topic](ptp-reference--secrets-and-identity.md).

## Open questions

- Which firmware did the unit run? The export does not say.
- What does the station side (side B) look like?
- Where does the per-link PTP key come from?
- What is `wlan1` for? It runs as a station on an automatic channel, with its own key.
