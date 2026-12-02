# Design: Config Resolver Contract + Snapshot Schema

## 2. Layer precedence

### 2.2 Merge semantics (one shared rule)

Composition uses the same algorithm the tree already trusts —
`TachyonHandler._deep_merge` (`tachyon.py:1271`), promoted in R1 to a shared,
vendor-semantics-free utility (proposed `provisioner/config_merge.py`):

- dict ∧ dict → recursive merge, later layer wins per key;
- **everything else (lists, scalars, `null`) → later layer replaces wholesale.**

The list rule is a real hazard and the design acknowledges it explicitly: e.g.
Tachyon's SSID lives at `wireless.radios.wlan0.vaps[0].ssid` — a naive overlay of
`{"wireless": {"radios": {"wlan0": {"vaps": [{"ssid": "x"}]}}}}` would replace the
whole `vaps` list and drop the base's security/profile settings. This is exactly
why `mode_config.py` uses path *injection* (`INJECT_FIELDS`,
`_set_nested_value` with `vaps[0].ssid`-style paths) rather than dict merge.
Rules that follow from this:

1. **Hand-authored role overlays** (R1) must contain complete list values when
   they touch a list. Overlay review checklist item, enforced by R1 tests on the
   shipped overlays.
2. **Role overlays must never contain secrets — and therefore must not touch
   identity fields.** Corollary of rule 1 that must be explicit: for Tachyon the
   passphrase lives inside `vaps[0]`, so a role overlay carrying a "complete"
   vap list element would embed a PSK in a git-committed file under
   `configs/templates/`. Forbidden. Secrets may only ever appear in snapshots
   and job-scoped data-dir artifacts (§4), never anywhere under
   `configs/templates/**`. Identity fields (SSID/PSK, static IP, PTP side)
   belong exclusively to the generated replacement layer (rule 3 below); role
   overlays are for site-role settings (services, VLAN plans, SNMP toggles,
   routing posture). R1 adds a lint test that shipped overlays contain no
   sensitive-shaped keys (reusing the `_is_sensitive_path` name heuristic as a
   guard, not as the correctness mechanism).
3. **Generated replacement overlays** (R5/R6) do not use dict merge for
   list-embedded fields at all: they are applied by path injection into the
   composed dict, reusing `mode_config.py`'s existing path grammar
   (`a.b[0].c`). The per-vendor paths come from `snapshot_identity_paths`, so
   the injection code is vendor-neutral.
