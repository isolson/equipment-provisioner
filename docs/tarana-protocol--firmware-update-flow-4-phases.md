# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Firmware Update Flow (4 Phases)

Observed timing from HAR: ~5.5 minutes total (upload ~28s, install ~2s,
user confirm gap ~2min, reboot + recovery ~2min).


### Phase 1: File Upload — `gnoi.file.File/Put` (WebSocket)

[Read this topic](tarana-protocol--phase-1-file-upload-gnoifilefileput-websocket.md).

### Phase 2: Package Install — `gnoi.system.System/SetPackage` (WebSocket)

[Read this topic](tarana-protocol--phase-2-package-install-gnoisystemsystemsetpackage-websocket.md).

### Phase 3: Reboot — `gnoi.system.System/Reboot` (HTTP POST)

**URL**: `POST http://<ip>/gnoi.system.System/Reboot`
**Transport**: Standard gRPC-web HTTP POST (NOT WebSocket)

Request body: 5 bytes — empty RebootRequest:
```
00 00000000              # gRPC: uncompressed, 0 bytes (empty proto)
```

Response: `grpc-status: 0` then device reboots.
The HTTP response arrives before the device actually reboots (~267ms round-trip).

---


### Phase 4: Post-Reboot Recovery

| Event | Time After Reboot |
|-------|-------------------|
| Device still responds | 0–13 seconds |
| First failed request (status=0) | ~13 seconds |
| Device offline | ~13s – ~2 minutes |
| First successful response | ~2 minutes |
| Normal operation resumes | ~2 min 15s |

The browser polls continuously through the reboot; it handles connection
failures gracefully and detects recovery by a successful `gnmi.gNMI/Get`.

---
