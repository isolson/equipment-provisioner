# AP Configuration Selection Feature - Implementation Plan

This page links to the detailed topics.

> **Production qualification:** The repository contains AP/PTP templates and
> an application path, but no vendor/mode is currently declared qualified.
> The kiosk and API keep these options disabled until Phase 4 hardware testing
> verifies the vendor-specific template fields and resulting device behavior.

This is an implementation plan. AP/PTP mode templates render allowlisted values in `provisioner/mode_config.py`. Standard provisioning templates do not render variables; the resolver uses deep merge and applies them as-is. See [Provisioning North Star](PROVISIONING_NORTH_STAR.md).


## Overview


After standard provisioning completes, allow the operator to change a device to AP mode with custom naming. Standard provisioning applies the SM (subscriber module) configuration by default.


## User Flow

[Read this topic](plan-ap-config--user-flow.md).

## Config File Structure


```
configs/templates/
├── tachyon/
│   ├── default.json      # SM config (current default)
│   ├── sm.json           # Explicit SM config (optional alias)
│   └── ap.json           # AP mode template rendered by mode_config.py
├── cambium/
│   ├── default.json      # SM config
│   └── ap.json           # AP config template
```


## Template Variables

[Read this topic](plan-ap-config--template-variables.md).

### SSID Generation by Device Type

[Read this topic](plan-ap-config--template-variables.md).

## API Design


### New Endpoint

```
POST /api/ports/{port_number}/apply-mode
```

**Request:**
```json
{
  "tower_number": 5,
  "direction": "north"
}
```

**Response:**
```json
{
  "success": true,
  "hostname": "tw05-north",
  "ssid": "NORTH",
  "device_type": "tachyon",
  "message": "AP configuration applied"
}
```

### Error Cases
- Device not connected/detected on port → 400
- No AP config template found → 404
- Device rejected config → 500 with device error


## Backend Components

[Read this topic](plan-ap-config--backend-components.md).

### 1. Config Template Loader (new module: `provisioner/ap_config.py`)

[Read this topic](plan-ap-config--backend-components.md).

## Frontend Components

[Read this topic](plan-ap-config--frontend-components.md).

### 1. Port Card Enhancement

[Read this topic](plan-ap-config--frontend-components.md).

## Implementation Order

[Read this topic](plan-ap-config--implementation-order.md).

## Decisions


1. **Tower Number Range**: Two digits (tw01-tw99)
2. **Reboot After Config**: Yes - trigger device reboot after AP config applied
3. **Config Persistence**: Yes - track AP assignments in database (same as SM provisioning)
4. **SM Mode Button**: Not needed - physical reconnection triggers SM re-provisioning
