# AP Configuration Selection Feature - Implementation Plan

## Template Variables

AP and PTP mode templates can use the approved `{{variable}}` placeholders below. The renderer in `provisioner/mode_config.py` replaces these values before it applies the template. Standard provisioning uses deep merge with literal values and does not support placeholders.

```json
{
  "system": {
    "hostname": "{{hostname}}",
    "systemname": "{{systemname}}"
  },
  "wireless": {
    "ssid": "{{ssid}}"
  }
}
```

Available variables:
- `{{hostname}}` - e.g., "tw05-north"
- `{{systemname}}` - e.g., "tw05-north"
- `{{ssid}}` - device-specific (see below)
- `{{tower}}` - raw tower number, e.g., "5"
- `{{tower_padded}}` - zero-padded, e.g., "05"
- `{{direction}}` - lowercase, e.g., "north"
- `{{direction_upper}}` - uppercase, e.g., "NORTH"

### SSID Generation by Device Type

| Device Type | SSID Format | Example |
|-------------|-------------|---------|
| Tachyon     | `{{direction_upper}}` | `NORTH` |
| Cambium     | `tw{{tower_padded}}-{{direction}}` | `tw05-north` |
