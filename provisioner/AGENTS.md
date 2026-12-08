# Provisioner instructions

## Architecture

Behavior is isolated in each vendor handler and firmware source. Handlers do not import one another; provisioning order comes from handler properties, not vendor branches in shared flow. `vendor_registry.py` owns metadata; derived maps and lists come from `VendorSpec`. `DeviceType` remains explicit and must match specs. Detection signatures and probes remain shared.

Use the verified SM baseline for the detected model. Offer AP or PTP only when that exact model and firmware transition is qualified. An AP capture is process evidence for that role, not a canonical template for another model. See `docs/PROVISIONING_NORTH_STAR.md`.

## Handler and registry standards

- `self._device_info` is populated before properties are checked in `provision()`. Change device behavior by overriding a handler property (`supports_dual_bank`, `config_after_all_firmware`, `update_triggers_reboot`, `verify_active_bank`, `fw2_skips_reboot`, `supports_password_change`). Properties may be conditional on `self._device_info.model`. Never add vendor branching to `base.py`, `port_manager.py`, or fingerprint flow. `base.py` must contain no vendor brand strings. Use `firmware_lookup_key()` for vendor lookup keys. `config_store.py` and `main.py` read class traits through `HandlerManager.handler_class_for()`.
- Do not add parallel vendor lists, sibling imports, or credential/IP/firmware registries. Register specs in `DeviceType` order; put device IPs in the spec address entry. Missing IPs delay detection by 120 seconds. Test detection ordering and behavior. Update consumers and detection support before removing a handler or firmware source.
- Follow `docs/HANDLER_DEVELOPMENT.md`. A vendor needs handler, optional firmware source, reviewed templates/evidence, `DeviceType`, `VendorSpec`, and detection support. Models use registered firmware patterns and `ConfigFamilySpec`; test `ConfigStore` resolution. Keep model behavior in its handler. Update `tests/test_vendor_registry.py` and `tests/test_vendor_golden.py`; run `rg -ni <vendor> provisioner/ configs/`. Cover siblings and new models. Run registry/golden, detection, handler, full-suite, static, and evidence checks. Record hardware qualification separately.
- Preserve Evolution Digital's `main.py` passive cross-port side-door outside `HANDLER_MAP`. Preserve MikroTik netinstall/ZTP/BOOTP and `MIKROTIK_OUIS` / ED-OUI gates for destructive operations. Preserve fingerprint probe order and confidence weights, including MikroTik `:8728` first.

## Field ownership and qualification

Every config field has one owner: `fleet_policy`, `role`, `secret`, `device_default`, or `mode_action`. Handlers declare one `FIELD_OWNERSHIP` table. Templates must not contain secrets, device defaults, site identity, or unclassified fields. Values trace to `values` paths in committed fixtures. Offer a post-provision mode only after both transition directions appear in a bench manifest (`provisioner/qualification.py`). Before changing an endpoint or request shape, read and cite `bench-evidence/<vendor>/<model>/<firmware>/capture-summary.md` next to the HAR.

## Provisioning flow

Default: Login -> Info -> FW1 -> Reboot -> Verify -> Config -> Config Verify -> Secrets -> FW2 -> Reboot -> Verify. Config verification uses `provisioner/field_ownership.py`; `apply_secrets()` writes host credentials, never templates.

With `config_after_all_firmware=True`: Login -> Info -> FW1 -> Reboot -> Verify -> FW2 -> Reboot -> Verify -> Config (no verify). Use only when config makes the device unreachable, and make it model-conditional when needed.

## Read before changing

Read `docs/HANDLER_DEVELOPMENT.md` for handlers and models. Single-vendor builds use `PROVISIONER_VENDORS=<vendor>` in the service environment (operator only). Read `docs/ARCHITECTURE_ISOLATION_REVIEW.md` and `docs/epic-vendor-isolation-refactor.md` for cross-vendor work. Read `docs/cambium-config.md` for Cambium. Read `docs/mikrotik-netinstall.md` before Netinstall or BOOTP changes (RouterOS 7.20+ device-mode, -s, and admin first-login quirks). Read `docs/EVIDENCE_HANDOFF.md`, then `docs/BENCH_EVIDENCE.md`; the operator uses `docs/EVIDENCE_RUNBOOK.md` for captures, and `docs/EVIDENCE_CONTRIBUTING.md` and `bench-evidence/INVENTORY.md` cover evidence contributions and missing records.
