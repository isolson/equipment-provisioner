# Network Provisioner Development Standards

## 2. Multi-Vendor Device Support

### Handler Architecture
- Each device vendor MUST have its own handler class in `provisioner/handlers/`
- All handlers MUST inherit from `BaseHandler` and implement the required interface
- Vendor-specific logic stays in vendor handlers - no vendor code in shared modules

### Handler Interface Contract
All handlers must implement:
```python
async def connect(self) -> bool
async def disconnect(self) -> None
async def get_info(self) -> DeviceInfo
async def backup_config(self) -> bytes
async def apply_config(self, config: Dict[str, Any]) -> bool
async def upload_firmware(self, firmware_path: str) -> bool
async def update_firmware(self, bank: Optional[int] = None) -> bool
async def reboot(self) -> bool
async def get_firmware_version(self) -> str
```

### Handler Behavior Properties
Handlers override properties to control the provisioning flow — do NOT add vendor branching to `base.py`. See `docs/HANDLER_DEVELOPMENT.md` for the full property reference. Key properties: `supports_dual_bank`, `update_triggers_reboot`, `verify_active_bank`, `fw2_skips_reboot`, `config_after_all_firmware`, `supports_password_change`.

### Device Detection
- Fingerprinting logic determines device type from HTTP responses, banners, and other protocol evidence.
- Never assume device type based on IP address alone
- Detection must work with devices in factory-default state

### Credentials
- Each vendor may have different credential formats and defaults
- Handlers receive credentials via constructor - never hardcode credentials

### Login Flow (Credential Priority)
The provisioner attempts authentication in this order:

1. **Default/Built-in Credentials** - The configured factory credentials for each device type
2. **User-Configured Credential** - A single credential per device type that users can set via the UI settings page
3. **Interactive Prompt** - If both above fail, the UI prompts the user to enter credentials manually

This flow ensures:
- Zero-touch provisioning works for factory-default devices
- Fleet-wide custom credentials can be pre-configured
- One-off devices with unique passwords can still be provisioned

Implementation notes:
- The handler should attempt credentials in order and stop on first success
- Failed login attempts should be logged but not block the flow
- Interactive prompt should timeout after reasonable period (60s)
- Never store user-entered credentials permanently without explicit consent
