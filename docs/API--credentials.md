# REST API & WebSocket Reference

## Credentials

### POST /credentials

Sets a temporary credential override for a port. The override is cleared after
use or when the service restarts.

**Request:**
```json
{
  "port_number": 1,
  "username": "admin",
  "password": "<device-password>",
  "device_type": "cambium"
}
```

### GET /credentials

List ports with credential overrides (passwords hidden).

### DELETE /credentials/{port_number}

Clear credential override for a port.

### GET /default-credentials

Returns all custom and built-in credentials for all device types. Passwords are masked.

**Response:**
```json
[
  {
    "device_type": "cambium",
    "username": "admin",
    "password_hint": "*****",
    "is_custom": false,
    "index": -1
  }
]
```

### GET /default-credentials/{device_type}

Get credentials for a specific device type.

### POST /default-credentials/{device_type}

Add a custom credential for a device type. Persisted to `credentials.json`.

**Request:**
```json
{
  "username": "admin",
  "password": "<device-password>"
}
```

### DELETE /default-credentials/{device_type}/{index}

Delete a custom credential by index. Built-in credentials cannot be deleted.
