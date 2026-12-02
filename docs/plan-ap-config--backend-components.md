# AP Configuration Selection Feature - Implementation Plan

## Backend Components

### 1. Config Template Loader (new module: `provisioner/ap_config.py`)

```python
class APConfigManager:
    def get_ap_template(device_type: str, model: str = None) -> Path
    def render_template(template: dict, variables: dict) -> dict
    def generate_naming(tower: int, ap: int) -> dict
```

### 2. API Endpoint (in `provisioner/web/api.py`)

- Validates port has a provisioned device
- Loads AP template for device type
- Renders template with variables
- Gets handler for device type
- Connects to device and applies config
- Returns result

### 3. Handler Updates

Handlers already have `apply_config()` - no changes needed.
May need to add reconnect logic if device was idle.
