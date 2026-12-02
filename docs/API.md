# REST API & WebSocket Reference

This page links to the detailed topics.

The provisioner web server exposes a REST API and WebSocket endpoint for monitoring and control. REST endpoints use the `/api` prefix. WebSocket status updates use `/ws/status`.

Base URL: `http://<host>:8080/api`

`GET /device-types` is the owner for the supported device-type list: `cambium`, `mikrotik`, `tachyon`, `tarana`, `ubiquiti`.


## First-Run Setup

[Read this topic](API--first-run-setup.md).

### POST /config-assets/upload

[Read this topic](API--post-config-assetsupload.md).

### GET /config-baselines?device_type=cambium

[Read this topic](API--get-config-baselinesdevicetypecambium.md).

### GET /setup/readiness

[Read this topic](API--first-run-setup.md).

### POST /setup/bundle/import

[Read this topic](API--post-setupbundleimport.md).

## Port Status

[Read this topic](API--port-status.md).

### GET /ports

[Read this topic](API--port-status.md).

## Provisioning

### POST /provision

[Read this topic](API--provisioning.md).

### POST /netinstall

[Read this topic](API--provisioning.md).

### POST /ports/{port_number}/mode-preview

[Read this topic](API--provisioning.md).

### POST /ports/{port_number}/apply-mode

[Read this topic](API--provisioning.md).

## Credentials

[Read this topic](API--credentials.md).

### POST /credentials

[Read this topic](API--credentials.md).

## Firmware Management

[Read this topic](API--firmware-management.md).

### GET /firmware

[Read this topic](API--firmware-management.md).

## Config Management

[Read this topic](API--config-management.md).

### GET /configs

[Read this topic](API--config-management.md).

## Snapshots

[Read this topic](API--snapshots.md).

### GET /snapshots

[Read this topic](API--snapshots.md).

## System


### GET /status

Get overall system status.

**Response:**
```json
{
  "running": true,
  "mode": "vlan",
  "uptime_seconds": 3600.0,
  "total_ports": 6,
  "active_ports": 3,
  "devices_detected": 2,
  "provisioning_in_progress": 1
}
```

### GET /device-types

Get list of supported device types and their firmware file extensions.

- `device_type` — One of: `cambium`, `mikrotik`, `tachyon`, `tarana`, `ubiquiti`

### GET /test

Health check endpoint. Returns `{"status": "ok"}`.


## Switch Integration


### POST /switch/port-event

Receive port link-state webhooks from the MikroTik switch. This enables immediate device detection without polling.

**Request:**
```json
{
  "port": "ether1",
  "link_up": true,
  "speed": "1Gbps"
}
```

### GET /switch/port-mapping

Get the mapping of MikroTik port names (e.g., `ether1`) to provisioner port numbers (1-6).


## Display Control


### POST /display/sleep

Put the kiosk display to sleep (blank screen).

### POST /display/wake

Wake the kiosk display.

### GET /display/status

Get display state and configuration.

**Response:**
```json
{
  "available": true,
  "sleeping": false,
  "sleep_timeout": 300,
  "wake_on_connect": true
}
```

---


## WebSocket

[Read this topic](API--websocket.md).

### WS /ws/status

[Read this topic](API--websocket.md).
