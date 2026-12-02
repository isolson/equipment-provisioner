# Cambium bench validation — 2026-09-10

## Final handoff

Both Cambium units passed factory-reset provisioning on their recorded firmware.
The kiosk/web service and watchdog are restored. AP/link, management VLAN DHCP
and reachability, traffic, and cold power-cycle persistence remain operator
acceptance work. Firmware was already current on these Cambiums; no new
migration path was qualified. No switch PoE cycle was required during these runs.

Final scoped source hashes:

- Cambium handler: `e9ac89ecc73bcb8840e264809ab5849d31e592c447c799b659fb2bc7fc683b74`
- Config schema: `67d272ff813f9c237da31991c8d51659b06119ca968a30bb586d42bfb9d4de35`
- Main credential forwarding: `8bc8c42990777be824c705dd2247561b105d64d5bb1d2f218b76e6bd35c73add`

Local review patch: `.context/cambium-secret-recovery.patch`, against the
original deployed snapshots. It includes the focused acceptance tests and the
main setup-to-handler secret forwarding regression.
