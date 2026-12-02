# Design: Config Resolver Contract + Snapshot Schema

## 2. Layer precedence

### 2.5 Interaction with mode templates

Mode config (`mode_config.py`, `POST /ports/{n}/apply-mode`, `web/api.py:2510`)
stays a separate post-provisioning path, out of the resolver's scope:

- It remains the **only** placeholder-rendering path. Base templates and role
  overlays go through `load_config_template()`, which rejects `{{...}}`.
- Time-ordering defines effective precedence: mode config is applied *after*
  provisioning, so its field injections (SSID/hostname) overwrite whatever the
  resolver composed. That is correct today and stays correct.
- R6 (PTP replacement) will *reuse* the mode machinery's naming/side model
  rather than duplicate it: a snapshot's `ptp_role` + `ptp_link_id` (§3) map
  onto `generate_ptp_naming` inputs. Design detail deferred to R6.
- Noted for the VendorSpec effort (epic #69), not this epic:
  `mode_config.py`'s `INJECT_FIELDS`/`AP_SSID_PATTERNS` dicts and the
  `("cambium", "tachyon")` gate at `web/api.py:2546` are pre-existing vendor
  enumerations. `snapshot_identity_paths` (a handler trait) intentionally
  supersedes the *mechanism* so these can migrate into handler traits later; this
  epic must not add a new copy of that knowledge, and does not.
