# REST API & WebSocket Reference

## Port Status

### GET /ports

Returns the status of all six provisioning ports.

**Response:**
```json
[
  {
    "port_number": 1,
    "vlan_id": 1991,
    "link_up": true,
    "device_detected": true,
    "device_type": "cambium",
    "device_ip": "169.254.1.1",
    "device_model": "ePMP 3000",
    "provisioning": false,
    "last_activity": null
  }
]
```

### GET /ports/{port_number}

Returns the status of one port.

**Response:** Same shape as one element of the `/ports` array.

### Result reason

`result_reason` is `"login_failed"` when the device refused every login. The
connection failure kind was `authentication`. Otherwise it is `null`.
`reset_instruction` is the factory-reset action line for the device. The
server resolves it from the vendor registry when the run fails.

```json
{
  "port_number": 6,
  "result_reason": "login_failed",
  "reset_instruction": "Hold the reset button 10 s while the device stays powered.",
  "presentation": {
    "phase": "login_failed",
    "tone": "warning",
    "headline": "Login failed: reset may resolve",
    "detail": "Hold the reset button 10 s while the device stays powered."
  }
}
```

The fields stay set while the device reboots after the reset. The next
provisioning run clears them. The model table is in
[Troubleshooting](TROUBLESHOOTING.md#login-failed-reset-may-resolve).

### GET /ports/{port_number}/events

Return the server-owned timeline for one port, oldest first. Query
`since=<seq>` returns only newer entries; `limit` caps the count (max 500).
Entries carry step names, results, mode changes, link events, and verify
mismatch field names. They never carry a credential or a device secret.

```json
{"port_number": 4, "latest_seq": 12, "events": [
  {"seq": 11, "ts": 1756760000.1, "kind": "step_finished", "key": "config_verify",
   "label": "Config verify", "status": false, "detail": "mismatch: mgmtVLANVID", "run_id": "4-1756759900"}
]}
```

The WebSocket broadcasts each new entry as `{"type": "port_event", "port_number": 4, "event": {...}}`.

### POST /ports/{port_number}/identify

Runs device fingerprinting again on a port. The port must have link-up status.

**Response:**
```json
{
  "device_detected": true,
  "device_type": "cambium",
  "device_ip": "169.254.1.1"
}
```
