# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Authentication

Every request carries credentials as **custom HTTP headers** (no cookies, no bearer tokens):

```
user: <device-user>
password: <device-password>
source: device-ui
content-type: application/grpc-web+proto
x-grpc-web: 1
```

- **HTTP requests**: headers go directly on the POST request.
- **WebSocket**: the upgrade can't carry custom headers, so credentials are sent
  as the **first binary WebSocket message** in `key: value\r\n` format (same
  header block above, encoded as UTF-8 bytes).

### Factory default credentials

| Username | Password   |
|----------|------------|
| `<device-user>` | `<factory-password>` |

### Auth failure detection

Tarana returns **HTTP 200 even on auth failure**. The error is signalled via:

1. `Grpc-Status` / `Grpc-Message` **HTTP response headers** (check first)
2. gRPC **body trailers** (flag `0x80` frame with `grpc-status: N`)

A `Grpc-Status` of `0` = success. Any non-zero value is an error.

---
