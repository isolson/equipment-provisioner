# Design: Config Resolver Contract + Snapshot Schema

## 2. Layer precedence

### 2.4 Interaction with full-export templates

Tachyon `.tar` exports and full-export-shaped JSON remain full-export inputs for
resolver composition. The resolver must not treat them as ordinary role-delta
bases. The Tachyon handler has a separate device-API compatibility step: its
current 30x firmware rejects older sparse exports unless the POST contains the
complete current-firmware document. The handler therefore reads the live
`/cgi.lua/config` document, deep-merges the export over that document, and posts
the result inside the UI's `{"data": ...}` envelope. Export values win at each
path, while fields that the export omits come from the live schema. The
Tachyon handler also preserves the live `services.remote_syslog.enabled` value
because the captured firmware rejects the legacy export's disabled value.

Composition-wise, two distinct cases still apply:

- **Role overlays on a full-export base:** *forbidden in v1.* A full export is an
  interlocked complete config; a partial delta can produce combinations the
  device never validated together (the epic's follow-up #2). Mechanically: if
  the resolved base is a `.tar`/`.tar.gz`, or `handler_class.is_full_config_export(loaded)`
  is true for a JSON base, and a role overlay would apply, the resolver refuses
  the overlay, resolves base-only, and records a note. On paper, composition is
  actually well-defined (merge into the export dict, then let the handler
  complete the device-specific POST) —
  bench may relax this later; until then the conservative rule holds.
- **Replacement on a full-export vendor:** modeled as **snapshot-as-base**, not
  as an overlay. The predecessor's snapshot `raw` export becomes the base
  layer. For Tachyon, the handler still completes that raw export from the
  successor's live schema before POST; whether per-unit fields are safe to
  carry between units remains a bench question (§6.7 row H2).
