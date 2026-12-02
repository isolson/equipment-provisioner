# Handler Development Guide

## Testing a Handler

1. **Local test without provisioner:**
```python
handler = TachyonHandler(
    ip='192.168.1.1',
    credentials={'username': 'root', 'password': 'admin'},
    interface='en0'  # Optional, for VLAN binding
)

# Test connect
connected = await handler.connect()
print(f"Connected: {connected}, Error: {handler.login_error}")

# Test get_info
info = await handler.get_info()
print(f"Model: {info.model}, Serial: {info.serial_number}")

# Test firmware banks
banks = await handler.get_firmware_banks()
print(f"Banks: {banks}")
```

2. **Test full provision flow:**
```python
result = await handler.provision(
    config_path='/path/to/config.json',
    firmware_path='/path/to/firmware.bin',
    on_progress=lambda step, ok, detail: print(f"{step}: {ok} - {detail}")
)
print(f"Success: {result.success}, Error: {result.error_message}")
```
