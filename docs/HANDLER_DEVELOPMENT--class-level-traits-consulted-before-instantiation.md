# Handler Development Guide

## Handler Properties (Provisioning Behavior Flags)

### Class-Level Traits (consulted before instantiation)

Unlike the instance properties above (which may depend on `self._device_info`),
these are plain **class attributes**. `config_store.py` and `main.py` read them
via `HandlerManager.handler_class_for(device_type)` *before* a handler instance
exists — during config-template lookup and the pre-provision model preflight.
Never branch on vendor names in shared modules; add/override a trait instead.

| Trait | Default | Effect When Overridden |
|-------|---------|------------------------|
| `allows_prefixed_config_exports` | `False` | `True`: template lookup also matches timestamp-prefixed exports (e.g. `20260424.143334.TNA-303L-65.tar` for model `TNA-303L-65`). Tachyon: `True` |
| `allows_arbitrary_template_fallback` | `True` | `False`: when no model/alias/default template matches, do NOT fall back to an arbitrary file in the vendor's template dir. Disable for vendors with product-family templates where cross-applying configs is dangerous. Tachyon: `False` |
| `config_alias_prefix_matching` | `False` | `True`: `CONFIG_MODEL_ALIASES` keys also match as model-name prefixes (`tna-305` covers `tna-305-xyz`). Tachyon: `True` |
| `requires_model_preflight` | `False` | `True`: when fingerprinting identifies the vendor but not the model, run a read-only login/get-info preflight (`HandlerManager.login_and_get_info`) before firmware/config asset lookup. Enable for vendors with model-specific assets. Tachyon: `True` |
| `upload_role_for_model(model)` | `None` | Supplies a handler-owned role while packaging a structured upload when the model determines one. Return `None` for a model that needs an explicit role. This does not change the standard SM provisioning baseline. Tachyon: TNA-301 → AP, TNA-302 → SM, TNA-303X → explicit |
| `supports_config_overlays` | `False` | `True`: the config resolver (`config_resolver.py`) may compose site-role overlays over this vendor's base template. `False` refuses overlays with an operator-visible note (base-only resolution). Enable per vendor **only after bench verification** — no vendor sets it yet. See "Site-Role Config Overlays" below |
| `qualified_post_provision_modes` | `()` | Declares deployment modes the handler *advertises* after standard provisioning. The evidence matrix (`provisioner/qualification.py`) decides which advertised modes are *offered* for the exact model and firmware: both transition directions must be recorded as `success` in a bench manifest. Family membership advertises PTP for Cambium ePMP 3K/4K and Tachyon TNA radios; nothing is offered without evidence. Shared code must not maintain a vendor allowlist. |
| `FIELD_OWNERSHIP` | `None` | The vendor's field ownership contract (`provisioner/field_ownership.py`, `docs/PROVISIONING_NORTH_STAR.md`). One table maps each field path to one owner: `fleet_policy`, `role`, `secret`, `device_default`, or `mode_action`. Anything unlisted is a device default. `scripts/check_templates.py` lints every template against it and the upload API refuses violations. Cambium, Tachyon, Ubiquiti declare one; MikroTik and Tarana are `None`. |
| `applied_config_expectations()` | `None` | Instance hook. Returns the read-back expectation set for the config just applied, normally `field_ownership.expected_values(FIELD_OWNERSHIP, applied)`. `provision()` passes it to `verify_config()`. Mismatched field names land in `last_verify_mismatches` (never values). |
| `pending_secrets()` / `apply_secrets()` | host `wpa_key`, `snmp_community` / no-op | Secrets never live in a template. After config verify, `provision()` writes `pending_secrets()` through `apply_secrets()` and records a `secrets` step. Cambium writes `wirelessInterfaceEncryptionKey` and `snmpReadOnlyCommunity` via `set_param`; Tachyon merges `services.snmp.v2.ro.community` into the live config. Presence only, never verified by value. |
| `requires_ptp_settings` | `False` | `True`: PTP mode must load a vendor settings profile and pass the handler's `generate_ptp_settings()` contract. Naming-only fallback is rejected. Cambium and Tachyon set this to `True`. |
| `supports_manual_netinstall` | `False` | Exposes the guarded manual recovery action for this handler. MikroTik: `True`. The Netinstall API still requires a detected MikroTik OUI before it starts the destructive operation. |
| `manual_netinstall_label` | `"Recovery (Netinstall)"` | Operator-facing label for the manual recovery action. Override it when the recovery mechanism needs vendor-specific context. |
| `is_full_config_export(config)` | `False` (staticmethod) | Returns `True` when a loaded JSON config is a full device export, so the resolver refuses to compose partial overlays over it. The handler still owns the final apply semantics: Tachyon uses the export as the value overlay on a live current-schema document because its 30x API rejects sparse exports. Method-shaped because the answer depends on the config's content, not the vendor alone — still callable before instantiation. Tachyon: key-set heuristic |
