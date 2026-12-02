# REST API & WebSocket Reference

## Provisioning

### POST /provision

Starts manual provisioning for a port.

**Request:**
```json
{
  "port_number": 1,
  "custom_password": "<device-password>",
  "custom_username": "admin",
  "skip_firmware": false,
  "skip_config": false,
  "config_override": null,
  "role": null
}
```

Only `port_number` is required. All other fields are optional.

`role` selects a site-role config overlay for this job (an opaque string, for
example `tower`). When omitted or `null`, the server falls back to
`provisioning.default_role` in `config.yaml`; when neither is set, the job runs
role-less resolution. See
[HANDLER_DEVELOPMENT.md](HANDLER_DEVELOPMENT.md) "Site-Role Config Overlays".

**Response:**
```json
{
  "success": true,
  "job_id": null,
  "message": "Provisioning started for port 1"
}
```

**Errors:**
- `404` — Port not found
- `400` — No device detected on port
- `409` — Port already provisioning
- `503` — Provisioner not available

## Provisioning

### POST /netinstall

Starts MikroTik Netinstall on a port. The device must be in BOOTP/Netinstall
listening mode.

The pipeline fetches the fleet credentials and two scripts from the configured
backend. It flashes RouterOS, verifies the base-flash and phone-home state, and
registers the device. The device has no internet path during this process.

The pipeline also verifies the ship-ready response. It clears stale role-lock
or check-in-secret state and repeats registration when required.

The per-port BOOTP listener calls this endpoint when it detects Netinstall mode.
An operator normally does not call it directly. See
[mikrotik-netinstall.md](mikrotik-netinstall.md).

**Request:**
```json
{
  "port_number": 5
}
```

**Response:**
```json
{
  "success": true,
  "job_id": null,
  "message": "Netinstall started for port 5"
}
```

The request returns immediately. The Netinstall pipeline runs in the
background and normally takes two to four minutes. Progress appears in the
checklist and WebSocket events used by other provisioning operations.

**Errors:**
- `404` — Port not found
- `409` — Port already provisioning
- `503` — Provisioner not available

## Provisioning

### POST /ports/{port_number}/mode-preview

Same body as `apply-mode`. Validates the request with the same rules and
returns what the change would do, without changing anything and without
reserving a PTP side.

```json
{"ok": true, "current_mode": "sm", "target_mode": "ptp", "ptp_link_id": "tw33-tw35",
 "ptp_side": "a", "peer": null, "template_found": true, "template_label": "PTP-A / ePMP 4616 / 5.11.1",
 "naming": {"hostname": "tw33a-tw35", "ssid": "tw33-tw35"},
 "changes": [{"field": "radio role", "from": "sm", "to": "ptp-a"},
             {"field": "hostname", "from": "standard SM", "to": "tw33a-tw35"}],
 "warnings": []}
```

A mode that the bench has not qualified returns `400` with the reason, for
example `PTP not qualified for ePMP 4518 on 5.11.1: no bench evidence`. A
port with a running mode change returns `409`.

## Provisioning

### POST /ports/{port_number}/apply-mode

Applies a qualified AP or PTP mode after standard SM provisioning is complete
and verified. It also restores the standard SM config for a device that is
already in AP or PTP mode.

To restore SM, send only the mode value:

```json
{
  "mode": "sm"
}
```

The server resolves the same standard SM template used by provisioning. It
applies and verifies that template before it clears the selected device mode
and PTP link state. If the link has a peer, the peer side remains registered.
If the apply or verification fails, the existing PTP state stays in place. The
request does not update firmware or antenna gain.

For PTP, send `my_tower` and `remote_tower` (both 1-99). The server assigns
side A or B, reserves that side before the background task starts, and checks
the peer family against the certified family matrix. The server uses the
ascending tower order for the link ID and SSID. Reversing the two tower values
does not change the SSID. Cambium and Tachyon PTP handlers require a
protected vendor settings profile that matches the device firmware. The request
returns `409` when the peer family is not certified, a side is in use, or the
required profile is missing or incomplete.

```json
{
  "mode": "ptp",
  "my_tower": 32,
  "remote_tower": 18
}
```

PTP profiles contain radio settings and can contain secrets. Keep them in the
host-only runtime template store. Do not commit them or include them in setup
bundles. See [HANDLER_DEVELOPMENT.md](HANDLER_DEVELOPMENT.md) for the handler
contract and [cambium-config.md](cambium-config.md) for the Cambium profile
workflow.
