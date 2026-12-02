# Handler Development Guide

This page links to the detailed topics.

This document outlines the standards and flow for building device handlers in the network provisioner.

Before you develop a new model or change a hardware API, follow the
[Bench Evidence SOP](BENCH_EVIDENCE.md). A device capture is required for
model-specific endpoints, payloads, and configuration shapes.

The current Tachyon scope covers the TNA-301, TNA-302, TNA-303X, and TNA-303L
families. TNA-305X, TNA-305A, and TNS-100 are out of scope until their bench
evidence is available.


## Handler Architecture

[Read this topic](HANDLER_DEVELOPMENT--handler-architecture.md).

## Handler Properties (Provisioning Behavior Flags)

[Read this topic](HANDLER_DEVELOPMENT--handler-properties-provisioning-behavior-flags.md).

### PTP family certification

[Read this topic](HANDLER_DEVELOPMENT--ptp-family-certification.md).

### Class-Level Traits (consulted before instantiation)

[Read this topic](HANDLER_DEVELOPMENT--handler-properties-provisioning-behavior-flags.md).

### Class-Level Traits (consulted before instantiation)

[Read this topic](HANDLER_DEVELOPMENT--class-level-traits-consulted-before-instantiation.md).

### When `config_after_all_firmware` Is True

[Read this topic](HANDLER_DEVELOPMENT--when-configafterallfirmware-is-true.md).

### Property Combinations by Vendor

[Read this topic](HANDLER_DEVELOPMENT--property-combinations-by-vendor.md).

### Post-Config Link Loss (the "unreachable after config" pattern)

[Read this topic](HANDLER_DEVELOPMENT--post-config-link-loss-the-unreachable-after-config-pattern.md).

## Required Methods

[Read this topic](HANDLER_DEVELOPMENT--required-methods.md).

### 1. `connect() -> bool`

[Read this topic](HANDLER_DEVELOPMENT--required-methods.md).

## Authentication Flow


```
ensure_connected()
  ├─ session is usable → reuse it
  └─ no usable session → connect()
       ├─ success → continue
       ├─ authentication failure → stop and prompt
       └─ transient failure → retry within handler limit
```


## Provisioning Flow (called by base.py)

[Read this topic](HANDLER_DEVELOPMENT--provisioning-flow-called-by-basepy.md).

## Firmware Update Flow (Detailed)

[Read this topic](HANDLER_DEVELOPMENT--firmware-update-flow-detailed.md).

### Default Order (most devices)

[Read this topic](HANDLER_DEVELOPMENT--firmware-update-flow-detailed.md).

## UI Display Requirements

[Read this topic](HANDLER_DEVELOPMENT--ui-display-requirements.md).

### Port Card

[Read this topic](HANDLER_DEVELOPMENT--ui-display-requirements.md).

## Config File Locations


```
configs/
├── templates/
│   ├── cambium/
│   │   └── default.json       # Default Cambium config
│   ├── mikrotik/
│   │   └── default.rsc        # Default MikroTik config
│   ├── tachyon/
│   │   └── default.json       # Default Tachyon config
│   └── tarana/
│       └── default.json       # Default Tarana config
└── overrides/
    └── {MAC-ADDRESS}.json     # Per-device overrides
```

**Config lookup order:**
1. `templates/{device_type}/{model}.json` - Model-specific
2. `templates/{device_type}/default.json` - Default for type
3. `templates/{device_type}/*.json` - First file found


## Site-Role Config Overlays

[Read this topic](HANDLER_DEVELOPMENT--site-role-config-overlays.md).

## Firmware File Locations


```
firmware/
├── cambium/
│   └── ePMP-3000-v4.7.1.bin
├── mikrotik/
│   └── routeros-7.12.1.npk
├── tachyon/
│   └── tna-30x-1.12.3.bin
└── tarana/
    └── tarana-g1-2.5.0.bin
```

**Firmware lookup:**
1. `firmware/{device_type}/{model}-{version}.*` - Model-specific
2. `firmware/{device_type}/*` - First file found


## Credentials


**Default credentials** (per vendor):
```python
# In handler class
DEFAULT_CREDENTIALS = [
    {"username": "root", "password": "admin"},
]
```

**Custom credentials** (from web UI):
- Stored in `data/credentials.json`
- Passed to handler via `alternate_credentials` parameter


## API Response Handling

[Read this topic](HANDLER_DEVELOPMENT--api-response-handling.md).

### Always check for errors in JSON responses

[Read this topic](HANDLER_DEVELOPMENT--api-response-handling.md).

## Testing a Handler

[Read this topic](HANDLER_DEVELOPMENT--testing-a-handler.md).

## Common Mistakes


1. **Not returning model from get_info()** - UI shows "true" instead of model name
2. **Not handling 401 in JSON body** - Login appears successful but API calls fail
3. **Wrong cookie/token name** - Auth works but subsequent calls fail
4. **Not URL-encoding tokens** - Some tokens contain special characters
5. **Not clearing state between credential attempts** - Old tokens interfere


## Evidence before endpoints


Do not infer a vendor endpoint, form field, or apply sequence. Read the
capture summary for the exact model and firmware first
(`bench-evidence/<vendor>/<model>/<firmware>/capture-summary.md`). If no
summary exists, capture one on the bench (`docs/BENCH_EVIDENCE.md`) and run
`scripts/summarize_har.py`. Cite the record path in the handler comment.


## Adding a New Vendor

[Read this topic](HANDLER_DEVELOPMENT--adding-a-new-vendor.md).

### Adding a New Model to an Existing Vendor

[Read this topic](HANDLER_DEVELOPMENT--adding-a-new-model-to-an-existing-vendor.md).

### 1. Handler (`provisioner/handlers/{vendor}.py`)

[Read this topic](HANDLER_DEVELOPMENT--adding-a-new-vendor.md).

### 4. VendorSpec Registration (`provisioner/vendor_registry.py`)

[Read this topic](HANDLER_DEVELOPMENT--4-vendorspec-registration-provisionervendorregistrypy.md).

### 6. Testing

[Read this topic](HANDLER_DEVELOPMENT--6-testing.md).
