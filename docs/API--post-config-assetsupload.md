# REST API & WebSocket Reference

## First-Run Setup

### POST /config-assets/upload

Multipart form. The page sends `device_type`, `family`, `role` (`AP` or
`PTP`), and either `profile` (AP direction: `North`, `East`, `South`,
`West`) or `link_profile` (`twXX-twYY`) plus `ptp_side` (`a` or `b`). The
mode follows from the role and side. The file kind is inferred: a complete
Cambium device export becomes a protected field export and its firmware is
read from the export; anything else is a standard profile. The upload is
reduced by the field ownership contract and refused, naming the fields, when
it still carries a secret, a device default, or an identity field. SM
baselines are never uploaded; they come from git (`/config-baselines/sync`).
The legacy fields `mode`, `asset_kind`, `firmware`, and `scope` are still
accepted; `scope=shared` is refused.
