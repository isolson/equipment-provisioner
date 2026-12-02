# TNA-303L-65 bench validation — 2026-09-09

## Switch access for future kiosk PoE controls — 2026-09-10

The supplied infrastructure-switch credential authenticated successfully using
RouterOS API. The switch reports CRS112-8P-4S, with PoE controls on ether1–ether8.
Ether4 is up and configured for forced-on PoE. The credential is stored privately
in root-owned `/var/lib/provisioner/switch-management-credentials.json` (0600).
This is infrastructure access, not a replacement for provisioned MikroTik device
credentials. The kiosk power-cycle action and runtime credential integration
are not implemented by this access check. Before enabling an action, verify
physical port mapping and preserve each port's prior PoE mode on restoration.
