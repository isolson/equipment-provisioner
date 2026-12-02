# Vendor isolation: current architecture

## What is isolated

`provisioner/vendor_registry.py` contains one `VendorSpec` registration per
vendor. `DeviceType` remains an explicit enum in `fingerprint.py`; a consistency
test requires enum members and specs to agree. These are the two shared
registration edits for a new vendor, in addition to its implementation/assets
and any required detection support.

| Consumer | Source |
| --- | --- |
| Handler dispatch | `handler_map()` → `HANDLER_MAP` |
| Firmware fetchers | `firmware_source_map()` → `SOURCE_MAP` |
| Model-to-firmware matching | `model_firmware_patterns()` |
| Device addresses and boot probes | `link_local_ips()` → `vendor_ips.py` |
| Credential and firmware defaults | `credential_defaults()`, `firmware_source_config_defaults()` |
| API credentials and UI metadata | `builtin_ui_credentials()`, `ui_styles()` |
| CLI/API/setup device lists | `provisionable_device_types()` → handler map |
| Model families and PTP compatibility | `ConfigFamilySpec` and registry lookup helpers |

`handlers/__init__.py` and `firmware_sources/__init__.py` do not maintain
vendor imports. Tests cover stale imports, import order, fake-vendor addition,
registration removal, and restricted-vendor boot. `PROVISIONER_VENDORS` selects
active specs; it is not a security boundary or proof of hardware support.

The shared `BaseHandler.provision()` flow uses handler properties. It contains
no vendor brand strings. Vendor handlers do not import sibling vendor handlers.
Firmware transport, configuration payloads, credentials and model differences
belong in the relevant handler. `FIELD_OWNERSHIP` defines what a template can
write and what readback must verify; it does not itself prove that every
required deployment setting has been declared.
