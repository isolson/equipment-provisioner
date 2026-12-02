# Design: Config Resolver Contract + Snapshot Schema

## 2. Layer precedence

### 2.6 Existing implicit layers, unchanged

For completeness, the layers that already exist today and keep their current
positions relative to the resolver's output:

| Existing mechanism | Position | v1 treatment |
|---|---|---|
| `apply_config_{vendor}` feature flags | gate after resolution (`main.py:606`) | unchanged — can null the whole config |
| Tarana inline settings (`main.py:615`) | inline `config` beats `config_path` in `provision()` | unchanged; future candidate for a "vendor-settings layer" |
| MAC device overrides (`store.get_device_override`) | separate second provision pass (`main.py:699`) | unchanged; future candidate for a fourth layer |
| Mode templates | applied after provisioning | unchanged (§2.5) |

---
