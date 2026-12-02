# Handler Development Guide

## Adding a New Vendor

### 4. VendorSpec Registration (`provisioner/vendor_registry.py`)

One `register(VendorSpec(...))` call per vendor — together with the `DeviceType` enum member (step 2), this is the whole shared-registration budget (Story 6 / #76). Every other vendor enumeration derives from the spec:

| Spec field | Derived views |
|---|---|
| `handler_cls` | `HandlerManager.HANDLER_MAP`, and via `provisionable_device_types()` the CLI choices, API device-type validation, and setup rows |
| `firmware_source_cls` + `firmware_source_defaults` | `FirmwareChecker.SOURCE_MAP`, `config._default_firmware_sources()` |
| `default_credentials` (+ `builtin_ui_credentials` if the shipped login differs) | `config._default_credentials()`, `BUILTIN_CREDENTIALS`, setup credential hints |
| `link_local_ips` | `vendor_ips.VENDOR_LINK_LOCAL_IPS`, the `.ALL` probe list, the boot-ping list, `DeviceIPsConfig` defaults. The first IP is the vendor's primary/default address. New vendors append to the probe order; existing vendors' probe positions are pinned by the historical order tuples in `vendor_ips.py`/`config.py` — don't touch those when adding |
| `model_firmware_patterns` | `FirmwareManager.MODEL_FIRMWARE_PATTERNS` (firmware-file lookup; distinct from any handler-local validation dict, which is a class trait) |
| `config_template_dir` | consistency-tested against `configs/templates/` |
| `ui_style` (`name`, `color`) | kiosk vendor cards via `vendor_ui_metadata()`; drop an icon at `web/static/vendor-icons/{vendor}.png` |

Rules:

- Register in `DeviceType` declaration order (a test asserts it) — registration is explicit and deterministic, never filesystem discovery
- Specs hold enumeration **data** only; behavior and class-level traits stay on the handler class (the spec points at the class)
- Documented exceptions: Evolution Digital registers with `provisionable=False` (dispatched via the `main.py` side-door, no `HANDLER_MAP` entry); `MockHandler` stays outside the registry
- `tests/test_vendor_registry.py` enforces spec↔enum↔view consistency; `tests/test_vendor_golden.py` locks the derived values — update both in the same commit as an intentional vendor change
- Single-vendor builds: set `PROVISIONER_VENDORS=<vendor>[,<vendor>...]` in the service environment to filter every derived view (excluded vendors vanish from detection, CLI, API, setup, and UI with no ImportError)
