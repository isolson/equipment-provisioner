# Ubiquiti Wave Device Configuration

## Implementation Status

### Implemented in ubiquiti.py
- [x] `connect()` - Authentication with x-auth-token
- [x] `get_info()` - Device info retrieval
- [x] `apply_config()` - Configuration PUT with verification
- [x] `upload_firmware()` - Firmware upload
- [x] `update_firmware()` - Firmware status polling
- [x] `reboot()` - Device reboot
- [x] `wait_for_reboot()` - Reboot verification
- [x] `set_password()` - Password change (NEW)
- [x] `configure_snmp()` - SNMP configuration (NEW)
- [x] `_get_config()` - Get current config helper (NEW)
- [x] Wave service fields identified from the Wave Nano HAR

### Not Implemented
- [ ] `backup_config()` - Config export (needs HAR analysis)
- [ ] Complete `/services` apply path, including syslog
- [ ] Post-apply verification for service fields
