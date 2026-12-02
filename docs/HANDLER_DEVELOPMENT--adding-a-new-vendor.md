# Handler Development Guide

## Adding a New Vendor

### 1. Handler (`provisioner/handlers/{vendor}.py`)

- Inherit from `BaseHandler`
- Set `DEFAULT_CREDENTIALS` for factory-default login
- Implement all required methods (see above)
- Override only the handler properties that differ from defaults (see table above)
- If a property depends on model (e.g., switches vs APs from the same vendor), make it conditional on `self._device_info.model` — this is populated before the property is checked


### 2. Device Detection (`provisioner/fingerprint.py`)

- Add to `DeviceType` enum
- Add HTTP header signatures with appropriate weights (see existing patterns)
- Add API probe if the device has a distinctive REST endpoint
- Detection must work on factory-default devices at their default IP


### 3. Firmware Source (`provisioner/firmware_sources/{vendor}.py`, optional)

- Subclass `BaseFirmwareSource` and implement `check_for_updates()` — only if the vendor has an unauthenticated download endpoint (Tarana doesn't; its firmware is uploaded manually)
- Do **not** add it to `firmware_sources/__init__.py` — that package deliberately no longer imports vendor modules; the class is referenced only from the vendor's spec (step 4)
- Add firmware version extraction regex in `firmware.py` if the vendor uses non-standard naming, and create the `firmware/{vendor}/` directory in the data repo


### 4. VendorSpec Registration (`provisioner/vendor_registry.py`)

[Read this topic](HANDLER_DEVELOPMENT--4-vendorspec-registration-provisionervendorregistrypy.md).

### 5. Config Templates (`configs/templates/{vendor}/`)

- Create vendor subdirectory
- Add model-specific templates as `{model}.json` (or `.rsc`, `.yaml`, `.tar`)
- Add model aliases to `CONFIG_MODEL_ALIASES` in `config_store.py` if needed
- Template format is vendor-specific — match what the handler's `apply_config_file()` expects


### 6. Testing

[Read this topic](HANDLER_DEVELOPMENT--6-testing.md).

### Adding a New Model to an Existing Vendor

[Read this topic](HANDLER_DEVELOPMENT--adding-a-new-model-to-an-existing-vendor.md).
