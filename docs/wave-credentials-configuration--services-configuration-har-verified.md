# Ubiquiti Wave Device Configuration

## Services Configuration (HAR Verified)

The Wave setup flow sends the full services object to `/services`. The supplied
Wave Nano capture contains these service sections:

- `snmpAgent`
- `systemLog`
- `pingWatchdog`
- `discoveryResponder`
- `bluetoothManagement`
- `sshServer`
- `unms`
- `lldp`
- `webServer`
- `ntpClient`

SNMP uses the `snmpAgent` field. Syslog uses the `systemLog` field.

### API Endpoint
```
PUT /api/v1.0/services
x-auth-token: <token>
Content-Type: application/json
```

### snmpAgent Structure
```json
{
  "snmpAgent": {
    "enabled": true,
    "community": "mycommunity",
    "location": "Site Name",
    "contact": "admin@example.com"
  }
}
```

### Full Services Object
When updating one service, GET the full services object, modify one section, and
PUT the full object back:

```json
{
  "snmpAgent": {
    "enabled": true,
    "community": "mycommunity",
    "location": "Site Name",
    "contact": "admin@example.com"
  },
  "systemLog": {
    "enabled": true,
    "server": "<site syslog server>",
    "port": 514,
    "level": "info",
    "klogLevel": "info"
  },
  "sshServer": {
    "enabled": false,
    "sshPort": 22,
    "passwordAuthentication": true
  },
  "webServer": {
    "enabled": true,
    "httpPort": 80,
    "httpsPort": 443,
    "httpEnabled": true,
    "httpsEnabled": true,
    "sessionTimeout": 15
  },
  "ntpClient": {
    "enabled": true,
    "ntpServers": ["ntp.svc.ui.com"]
  },
  "discoveryResponder": {
    "enabled": true
  },
  "lldp": {
    "enabled": true
  }
}
```
