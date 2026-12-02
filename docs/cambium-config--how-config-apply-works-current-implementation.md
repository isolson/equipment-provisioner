# Cambium ePMP Config API Reference

## How Config Apply Works (current implementation)

### Full config file (config_import path)
1. Template is loaded from `configs/templates/cambium/`
2. The model family SM baseline is selected (`ePMP-3K` or `ePMP-4K`). There
   is no shared profile and no cross-family fallback.
3. A native full export is uploaded to `/admin/config_import` with `skipIllegal=1`.
4. Poll `get_param` with `act=status&applyStatusNeeded=true` until `applyFinished=1`.
5. The contract-owned applied fields (fleet policy and role) are stored for verification.

### Individual fields (set_param path)
1. Used by `apply_ap_naming()` and `apply_config()` (dict input)
2. Flat keys wrapped: `{"device_props": {...}, "template_props": {"config_id": "0"}}`
3. URL-encoded and POSTed to `/admin/set_param`
4. Response checked for `"success": 1`

**The family SM baseline is used for initial provisioning and for SM restore.
AP and PTP exports are separate role profiles. The later mode workflow applies
the selected AP or PTP profile, then injects the generated site identity. A
mode is offered only after the bench recorded both transition directions
(`provisioner/qualification.py`).**
