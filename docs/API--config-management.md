# REST API & WebSocket Reference

## Config Management

### GET /configs

List all config files (templates and overrides).

**Response:**
```json
[
  {
    "device_type": "cambium",
    "filename": "default.json",
    "config_type": "template",
    "size": 4096,
    "modified": "2026-01-25T10:30:00",
    "path": "configs/templates/cambium/default.json"
  }
]
```

### GET /configs/{config_type}/{device_type}/{filename}

Read a config file's content. For JSON files, returns both raw content and parsed object.

`config_type` is `template` or `override`.

### POST /configs/upload

Upload a config file. Multipart form data.

**Form fields:**
- `file` — The config file (`.json`, `.rsc`, `.yaml`, `.tar`, `.tar.gz`)
- `config_type` — `template` or `override`
- `device_type` — See [`GET /device-types`](API.md#get-device-types) for the supported values.

JSON files are validated before saving.

### PUT /configs/{config_type}/{device_type}/{filename}

Update a config file's content in place.

**Request:**
```json
{
  "content": "{\"wirelessInterfaceSSID\": \"tower-01\"}"
}
```

### DELETE /configs/{config_type}/{device_type}/{filename}

Delete a config file.
