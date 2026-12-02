# Ubiquiti Wave Device Configuration

This page links to the detailed topics.

This document describes how to configure users, SNMP, syslog, and other
services on Ubiquiti Wave devices.


## Overview

[Read this topic](wave-credentials-configuration--overview.md).

## Authentication


Wave devices authenticate via POST to `/api/v1.0/user/login` and return an `x-auth-token` header used for subsequent requests.

```
POST /api/v1.0/user/login
Content-Type: application/json

{"username": "ubnt", "password": "ubnt"}

Response Headers:
x-auth-token: <token>
```


## Configuration API


### Get Current Configuration
```
GET /api/v1.0/system/airos/configuration
x-auth-token: <token>
```

### Apply Configuration
```
PUT /api/v1.0/system/airos/configuration
x-auth-token: <token>
Content-Type: application/json

<configuration JSON>
```


## Password Configuration (HAR Verified)

[Read this topic](wave-credentials-configuration--password-configuration-har-verified.md).

### API Endpoint

[Read this topic](wave-credentials-configuration--password-configuration-har-verified.md).

## Services Configuration (HAR Verified)

[Read this topic](wave-credentials-configuration--services-configuration-har-verified.md).

### API Endpoint

[Read this topic](wave-credentials-configuration--services-configuration-har-verified.md).

## Implementation Status

[Read this topic](wave-credentials-configuration--implementation-status.md).

### Implemented in ubiquiti.py

[Read this topic](wave-credentials-configuration--implementation-status.md).

## HAR Analysis Required

[Read this topic](wave-credentials-configuration--har-analysis-required.md).

### How to Capture HAR

[Read this topic](wave-credentials-configuration--har-analysis-required.md).

## Implementation Plan for set_password()

[Read this topic](wave-credentials-configuration--implementation-plan-for-setpassword.md).

## Usage Examples

[Read this topic](wave-credentials-configuration--usage-examples.md).

### Change Password

[Read this topic](wave-credentials-configuration--usage-examples.md).

## Testing


### Verify Password Change
After changing the password, verify by reconnecting:

```python
await handler.disconnect()
handler.credentials["password"] = new_password
if await handler.connect():
    print("Password verified - can login with new credentials")
```

### Verify SNMP Configuration
Use snmpwalk to verify SNMP is working:

```bash
snmpwalk -v2c -c mynetwork 192.168.1.20 sysDescr
```


## Troubleshooting


### Password Change Fails
1. Ensure you're connected and authenticated
2. Check if device uses different config structure (HAR analysis needed)
3. Try rebooting the device after password change

### SNMP Not Responding
1. Verify SNMP is enabled in the response
2. Check firewall settings on the device
3. Ensure correct community string


## Firmware Variants

[Read this topic](wave-credentials-configuration--firmware-variants.md).

### Firmware Mapping

[Read this topic](wave-credentials-configuration--firmware-variants.md).

## References


- [Password management on UBNT airOS (Unimus Forum)](https://forum.unimus.net/viewtopic.php?t=1372)
- [ISP Wireless - Guide to Security for airOS Devices (UISP Help)](https://help.uisp.com/hc/en-us/articles/22590879672471-ISP-Wireless-Guide-to-Security-for-airOS-Devices)
- [GitHub - euphdk/airos-config](https://github.com/euphdk/airos-config)
