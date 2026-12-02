# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Transport Overview

| Transport          | Used For                              | Endpoint Pattern                          |
|--------------------|---------------------------------------|-------------------------------------------|
| HTTP POST (gRPC-web) | gNMI Get/Set, Reboot (unary RPCs)   | `http://<ip>/gnmi.gNMI/Get`, `.../Reboot` |
| WebSocket          | File/Put and SetPackage (streaming RPCs) | `ws://<ip>/gnoi.file.File/Put` and `.../SetPackage` |

- **WebSocket sub-protocol**: `grpc-websockets`
- **WebSocket frame prefix**: Each client→server gRPC message is prefixed with a
  single byte before the standard gRPC 5-byte header:
  - `0x00` = data frame (followed by `[flag:1][length:4 BE][protobuf]`)
  - `0x01` = end-of-stream / half-close (standalone 1-byte message)
- **Server→client responses** use standard gRPC framing split across pairs of
  WebSocket binary messages: first the 5-byte header (`[flag:1][length:4 BE]`),
  then the payload in a separate WS message.
  - `flag 0x00` = data frame
  - `flag 0x80` = trailer frame (text: `grpc-status: N\r\n`)
- **All WebSocket messages are binary** (opcode 2), not text

---
