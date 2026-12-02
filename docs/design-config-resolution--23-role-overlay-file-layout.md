# Design: Config Resolver Contract + Snapshot Schema

## 2. Layer precedence

### 2.3 Role overlay file layout

Reuse the existing lookup machinery instead of inventing a convention:

```
configs/templates/{vendor}/roles/{role}/{model|alias|default}.{json,...}
```

- Searched with the same `_find_named_template` chain (model → alias → default)
  and the same class traits (`allows_prefixed_config_exports`,
  `config_alias_prefix_matching`) as the base lookup. **No** arbitrary-file
  fallback for overlays (an accidental overlay is worse than none).
- The available role set is *derived* — `roles/*` directories present across the
  template tree — so adding a role is a data change, not a code change, and no
  module grows a role enum.
- Missing overlay for an explicitly selected role: proposed behavior is
  **soft-proceed** — resolve base-only, record an operator-visible note
  ("no `tower` overlay for cambium/epmp-4518") in `ResolvedConfig.notes`,
  surfaced in the job log. Roles will roll out vendor-by-vendor; a hard error
  would block provisioning of not-yet-covered vendors. Product may prefer
  fail-hard — open decision §7 (D3).
