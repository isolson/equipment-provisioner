# Handler Development Guide

## Site-Role Config Overlays

Provisioning jobs can carry a **site role** (e.g. a tower deployment vs a
business/home install). The config resolver (`provisioner/config_resolver.py`,
the seam `main.py` calls instead of `store.get_config_template()` directly —
design: `docs/design-config-resolution.md`) composes an optional role overlay
over the base template:

```
configs/templates/{vendor}/roles/{role}/{model|alias|default}.json
```

Rules:

- **Roles are opaque strings derived from the template tree** — adding a role
  is a data change (create the directory), never a code change. No module may
  grow a role enum or role list.
- **Lookup reuses the base chain**: model → `CONFIG_MODEL_ALIASES` alias →
  `default.json`, honoring the same class traits
  (`allows_prefixed_config_exports`, `config_alias_prefix_matching`). There is
  **no** arbitrary-file fallback for overlays, and overlays are `.json` only —
  they are dict deltas, deep-merged over the base (dicts merge recursively,
  overlay wins per key; **lists and scalars replace wholesale**).
- **Overlays that touch a list must carry the complete list value** — and
  therefore **role overlays must never contain secrets or identity fields**
  (PSKs, passwords, SNMP communities, static IPs, SSIDs). Those belong to
  snapshots/replacement flows, never to git-committed files under
  `configs/templates/**`. `tests/test_role_overlay_lint.py` enforces the
  secret-shaped-key check on every shipped overlay.
- **Refusals soft-proceed**: if the vendor's handler has
  `supports_config_overlays = False` (the default), the base is a `.tar`
  full export, or `is_full_config_export()` fires on the JSON base, the
  resolver resolves base-only and records an operator-visible note. A missing
  overlay for a selected role also soft-proceeds with a note (roles roll out
  vendor-by-vendor).
- **No role selected ⇒ byte-identical passthrough** of the plain template
  lookup — the template file is not even opened. When an overlay does apply,
  the merged result is materialized as a job-scoped `0600` artifact under
  `/var/lib/provisioner/run/resolved/` and handed to the handler as a normal
  config file; the artifact is deleted after the job.

Tachyon export note: a `.tar` or full-export-shaped JSON file remains a
non-composable base for resolver purposes. During `apply_config_file`, the
Tachyon handler reads the live `/cgi.lua/config` document and deep-merges the
export over it before posting `{"data": ...}`. This supplies fields omitted by
older sparse exports while keeping exported values authoritative, except for
the captured live-owned remote-syslog enabled state. The
behavior is covered by `tests/test_tachyon_verify.py` and must not move into
`base.py` or the resolver.

Role selection: per-job via the API (`ProvisionRequest.role`; kiosk UI
exposure is a follow-up story) with a fallback default in `config.yaml`:

```yaml
provisioning:
  default_role: tower    # optional; omit for role-less resolution
```

**Host note:** like all template content, role overlay files must exist in the
data repo on the host (`/var/lib/provisioner/repo/configs/templates/...`) —
`deploy.sh` syncs code only. The `provisioning:` config section is likewise a
`/etc/provisioner/config.yaml` edit on the host (deploy does not touch it);
existing configs without the section keep working — the default is no role.
