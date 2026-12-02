# Handler Development Guide

## API Response Handling

### Always check for errors in JSON responses

Many APIs return HTTP 200 but include error in JSON body:

```python
# BAD - assumes 200 means success
if response.status == 200:
    return True

# GOOD - check JSON for errors
if response.status == 200:
    data = await response.json()
    if data.get("statusCode") == 401:
        self.login_error = "Invalid credentials"
        return False
```

### Cookie-based vs Bearer token auth

Check the vendor API documentation:
- **Tachyon**: Cookie-based (`Cookie: token=...`)
- **Cambium**: Session cookie or Bearer token
- **MikroTik**: RouterOS API protocol
