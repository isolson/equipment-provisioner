# Design: Config Resolver Contract + Snapshot Schema

## 3. Snapshot schema

### 3.1 Purpose and versioning

A snapshot is one unit's captured identity + native config, stored by the
snapshot store (R3) and consumed by replacement resolution (R5/R6). JSON, one
document per capture.

- `schema_version` (integer, starts at `1`) governs the snapshot document
  structure only — not the vendor-native `raw` payload.
- Readers must ignore unknown fields (forward compatibility) and must refuse
  documents with `schema_version` greater than they support.
- Any change that alters the meaning of an existing field bumps the version;
  adding optional fields does not.
