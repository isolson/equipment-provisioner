# Ubiquiti Wave Device Configuration

## Usage Examples

### Change Password
```python
from provisioner.handlers.ubiquiti import UbiquitiHandler

handler = UbiquitiHandler(
    ip="192.168.1.20",
    credentials={"username": "ubnt", "password": "ubnt"}
)

# Connect first
if await handler.connect():
    # Change password
    if await handler.set_password("new_secure_password"):
        print("Password changed successfully")
    else:
        print("Password change failed")
```

### Configure SNMP
```python
# After connecting...
if await handler.configure_snmp(
    community="mynetwork",
    location="Tower Site A",
    contact="admin@example.com",
    enabled=True
):
    print("SNMP configured successfully")
```

### Full Provisioning Flow with Credentials
```python
async def provision_wave_device(ip: str, old_password: str, new_password: str):
    handler = UbiquitiHandler(
        ip=ip,
        credentials={"username": "ubnt", "password": old_password}
    )

    try:
        # 1. Connect
        if not await handler.connect():
            return False, "Failed to connect"

        # 2. Get device info
        info = await handler.get_info()
        print(f"Device: {info.model}, FW: {info.firmware_version}")

        # 3. Change password from default
        if not await handler.set_password(new_password):
            return False, "Failed to change password"

        # 4. Configure SNMP
        if not await handler.configure_snmp(community="monitoring"):
            print("Warning: SNMP configuration failed")

        # 5. Apply other configuration, such as the hostname
        config = {
            "system": {"hostname": f"site-{info.serial_number}"},
        }
        if not await handler.apply_config(config):
            return False, "Failed to apply config"

        return True, "Provisioning complete"

    finally:
        await handler.disconnect()
```
