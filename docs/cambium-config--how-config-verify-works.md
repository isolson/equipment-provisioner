# Cambium ePMP Config API Reference

## How Config Verify Works

1. POST to `/admin/get_param` with `act=config_regular&debug=true`.
2. Parse `device_props` from the JSON response.
3. Compare the expectation set from the field ownership contract
   (`field_ownership.expected_values`): fleet policy and role fields as exact
   values, plus identity fields when the mode workflow applied them. Secrets
   and device defaults are never compared.
4. The result is tri-state: `True` when every field matched, `False` on a
   mismatch, `UNVERIFIED` when the read-back was incomplete.
5. Mismatched field names (never values) are recorded on
   `handler.last_verify_mismatches`, shown in the failure message and the port
   timeline.

---
