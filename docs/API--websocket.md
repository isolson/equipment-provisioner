# REST API & WebSocket Reference

## WebSocket

### WS /ws/status

Real-time status updates over WebSocket.

**Connection:** `ws://<host>:8080/ws/status`

On connect, the server sends an `initial_status` message with all port states. The server then broadcasts updates every 2 seconds (when clients are connected) and immediately on state changes.

### Server → Client Messages

All messages are JSON with a `type` field and `timestamp`.

#### `initial_status`
Sent once on connection. Contains full port state snapshot.
```json
{
  "type": "initial_status",
  "data": {
    "ports": {
      "1": {"vlan_id": 1991, "link_up": true, "device_detected": true, ...},
      "2": {"vlan_id": 1992, "link_up": false, ...}
    },
    "running": true
  },
  "timestamp": "2026-01-28T10:30:00"
}
```

#### `status_update`
Periodic full status broadcast (every 2s when clients are connected).
Same shape as `initial_status`.

#### `port_update`
Single port status change.
```json
{
  "type": "port_update",
  "port_number": 1,
  "data": {"link_up": true, "device_detected": true, "device_type": "cambium", ...},
  "timestamp": "..."
}
```

#### `provisioning_started`
```json
{
  "type": "provisioning_started",
  "port_number": 1,
  "device_type": "cambium",
  "job_id": 42,
  "timestamp": "..."
}
```

#### `provisioning_progress`
```json
{
  "type": "provisioning_progress",
  "port_number": 1,
  "job_id": 42,
  "step": "firmware_upload",
  "progress": null,
  "timestamp": "..."
}
```

#### `provisioning_completed`
```json
{
  "type": "provisioning_completed",
  "port_number": 1,
  "job_id": 42,
  "success": true,
  "data": {
    "message": "Complete",
    "label": {
      "type": "mikrotik_netinstall",
      "serial": "HKC0TEST123",
      "mac": "04:f4:1c:c2:06:80",
      "model": "hAP ax S",
      "copies": 1
    }
  },
  "timestamp": "..."
}
```

`data.label` is optional and currently emitted only for successful MikroTik
Netinstall runs after wifi-api registration and ship-ready assertions pass,
when `label_printer.enabled` is true.

#### `credentials_required`
Login failed; UI should prompt for credentials.
```json
{
  "type": "credentials_required",
  "port_number": 1,
  "device_type": "cambium",
  "device_ip": "169.254.1.1",
  "error": "Invalid credentials",
  "timestamp": "..."
}
```

#### `display_state`
```json
{
  "type": "display_state",
  "sleeping": true,
  "timestamp": "..."
}
```

### Client → Server Messages

#### `ping`
Server replies with `{"type": "pong"}`.

#### `subscribe`
Subscribe to specific update channels (currently all clients receive all updates).
```json
{"type": "subscribe", "channels": ["ports", "jobs"]}
```

#### `request_status`
Request an immediate full status update (same as `status_update`).
```json
{"type": "request_status"}
```
