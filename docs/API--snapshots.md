# REST API & WebSocket Reference

## Snapshots

Config snapshots captured from devices (R3 of the config-resolution epic).
Every response is **redacted** at a single choke point on the server: secrets
never leave the service. `identity.wireless.psk` is replaced by
`psk_present`/`psk_length`, the raw vendor blob is replaced by a
`content_present` marker, and any identity field not explicitly classified
public is omitted and listed in `redacted_fields`. There is **no** HTTP write
endpoint — snapshots are written in-process by the capture path.

### GET /snapshots

List snapshots, newest first.

**Query parameters** (all optional): `vendor`, `serial_number`, `mac_address`
filters; `limit` (default 50, maximum 200); `offset` (default 0).

Corrupt or newer-schema files on disk are skipped and counted in
`skipped_unreadable`.

### GET /snapshots/{id}

Get one snapshot, masked per the redaction map.

**Errors:**
- `404` — Unknown or invalid snapshot id
- `409` — Snapshot has a newer schema version than this service reads
- `422` — Snapshot file is corrupt or unreadable (it can still be deleted)

### DELETE /snapshots/{id}

Delete a snapshot. Allowed even for corrupt or newer-schema files, so manual
cleanup always works regardless of retention.

**Errors:**
- `404` — Unknown snapshot id
