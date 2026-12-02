# Cambium ePMP Config API Reference

## Key Categories

### Settable via set_param (CONFIRMED)

| device_props key | Description |
|---|---|
| `wirelessInterfaceSSID` | Wireless SSID |
| `snmpSystemName` | SNMP system name |
| `systemConfigDeviceName` | Device name shown in UI |
| `admin_password` | Admin password |
| `wirelessInterfaceEncryptionKey` | WPA key |
| `crashReporterEnable` | Crash reporter (0/1) |

### Read-only (NOT settable via set_param)

These are handled automatically by `config_import` with `skipIllegal=1`.

| device_props key / pattern | Description |
|---|---|
| `cambiumCurrentuImageVersion` | Active firmware version |
| `cambiumCurrentuImageIVersion` | Inactive firmware version |
| `cambiumCurrent*`, `cambiumConnected*` | System state / connection info |
| `cambiumEffective*` | Computed effective values |
| `cambiumSystem*`, `cambiumHardware*` | Hardware identifiers |
| `cambiumLicense*` | License state |
| `*Table` | Table or list data, such as MAC filters and QoS rules |
| `*Certificate`, `*Pem` | Certificate blobs |
| `*MacAddress`, `*SerialNumber` | Hardware IDs |
| `sysUpTime*`, `ethTx*`, `ethRx*` | Counters / statistics |
| `systemConfigSWLockBit`, `systemConfigHWLockBit` | Lock bits |

---
