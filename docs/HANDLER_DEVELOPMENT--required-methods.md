# Handler Development Guide

## Required Methods

Every handler MUST implement these methods:

### 1. `connect() -> bool`
Make one bounded authentication pass against the device.

The method can try the approved credential candidates. It must not contain an
unbounded transport retry loop. The shared session contract owns those
retries.

The method must set these values:

- On success, set `self._connected = True` and return `True`.
- On failure, set `self._connected = False` and set `self.login_error`.
- When the transport gives an exact result, call `set_connection_failure()`.

Use one of these failure kinds: `AUTHENTICATION`, `TRANSPORT`, `DEVICE_BUSY`,
or `INVALID_RESPONSE`. Do not put a password, token, cookie, or response body
in `login_error` or a log message.

### Connection and session contract

Shared flow code must use `ensure_connected()` before an in-band operation.
This method keeps a usable session. It does not log in again when
`is_connected` is true.

Use `refresh_connection()` only after a known reboot or a confirmed stale
session. This method disconnects first. It then uses the bounded retry policy.

Authentication failures stop after the first failed connection pass.
Transport, busy-service, and invalid-response failures can use the handler's
retry limit. The default limit is one attempt. Increase the limit only after
bench evidence confirms that the device service needs more time.

`verify_config()` has a session postcondition. A result of `True` or
`UNVERIFIED` must leave `is_connected` true. The provisioning flow reuses that
session for firmware bank 2. It must not force a logout and login between
configuration verification and the firmware upload.

Add tests for these cases:

- A usable session causes no new login.
- A transient failure uses the bounded retry limit.
- An authentication failure does not retry.
- Configuration verification and firmware bank 2 use the same session.
- Logs and errors do not contain credentials or session data.

### 2. `get_info() -> DeviceInfo`
Retrieve device information after successful login.

**Must populate:**
- `info.model` - Device model (e.g., "TNA-301", "ePMP 3000")
- `info.serial_number` - Serial number
- `info.hostname` - Current hostname
- `info.firmware_version` - Current firmware version
- `info.mac_address` - MAC address (if available)

**Important:** This data is displayed in the UI. If `model` is None, the UI shows "true" instead.

### 3. `get_firmware_banks() -> Dict` (for dual-bank devices)
Get firmware bank versions for UI display.

**Must return:**
```python
{
    "bank1": "1.12.2",      # Firmware version in bank 1
    "bank2": "1.12.3",      # Firmware version in bank 2
    "active": 2,            # Which bank is active (1 or 2)
}
```

### 4. `apply_config(config: Dict) -> bool`
Apply configuration dictionary to device.

### 5. `apply_config_file(config_path: str) -> bool`
Apply configuration from file. Must support:
- `.json` files - Parse and apply
- `.tar` / `.tar.gz` files - Extract `config.json` and apply

### 6. `upload_firmware(firmware_path: str) -> bool`
Upload firmware file to device.

### 7. `update_firmware(bank: int = None) -> bool`
Trigger firmware update after upload.

### 8. `reboot() -> bool`
Reboot the device.

### 9. `wait_for_reboot(timeout: int = 180) -> bool`
Wait for device to come back online after reboot.
