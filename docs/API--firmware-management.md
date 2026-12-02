# REST API & WebSocket Reference

## Firmware Management

### GET /firmware

List all firmware files on disk, organized by device type.

**Response:**
```json
[
  {
    "device_type": "cambium",
    "filename": "ePMP-3000-v4.7.1.bin",
    "version": "4.7.1",
    "size": 15728640,
    "modified": "2026-01-25T10:30:00",
    "path": "firmware/cambium/ePMP-3000-v4.7.1.bin"
  }
]
```

### POST /firmware/upload

Upload a firmware file. Multipart form data.

**Form fields:**
- `file` — The firmware binary
- `device_type` — See [`GET /device-types`](API.md#get-device-types) for the supported values.

### POST /firmware/url

Download firmware from a URL to the local store.

**Request:**
```json
{
  "url": "https://example.com/firmware.bin",
  "device_type": "cambium",
  "filename": "ePMP-v4.7.1.bin"
}
```

`filename` is optional; auto-detected from the URL if omitted.

### DELETE /firmware/{device_type}/{filename}

Delete a firmware file.
