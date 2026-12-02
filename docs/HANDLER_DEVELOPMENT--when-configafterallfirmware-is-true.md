# Handler Development Guide

## Handler Properties (Provisioning Behavior Flags)

### When `config_after_all_firmware` Is True

The TNS switch path is retained for future work. TNS-100 is not in the
current support scope.

The provisioning order changes from the default:

```
DEFAULT:           FW1 → Reboot → Verify → Config → Config Verify → FW2 → Reboot → Verify
config_after_all:  FW1 → Reboot → Verify → FW2 → Reboot → Verify → Config (no verify)
```

Config verification is skipped because the device may become unreachable after config changes the management network. The UI shows config_verify as "skipped" with a message explaining why.

**This property can be conditional on model.** For example, Tachyon only enables it for TNS switches (not APs):

```python
@property
def config_after_all_firmware(self) -> bool:
    model = getattr(self._device_info, 'model', '') or ''
    return model.lower().startswith('tns-')
```

The property is checked after `get_info()` has populated `self._device_info`, so model data is available.
