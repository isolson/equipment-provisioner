# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Firmware Update Flow (4 Phases)

### Phase 2: Package Install — `gnoi.system.System/SetPackage` (WebSocket)

**URL**: `ws://<ip>/gnoi.system.System/SetPackage`

| Msg # | Direction | Content |
|-------|-----------|---------|
| 0     | send      | Auth metadata (binary, 109 bytes) |
| 1     | send      | gRPC frame: **SetPackageRequest.package** |
| 2     | send      | gRPC frame: **SetPackageRequest.hash** (same MD5 from upload) |
| 3     | send      | EOS `0x01` |
| —     | recv      | Response headers, empty body, trailers `grpc-status: 0` |

Duration: ~2 seconds.

#### SetPackageRequest.package protobuf (msg 1)

**⚠ Tarana uses a NON-STANDARD Package proto.** The field numbers differ
from the OpenConfig gNOI spec.

Standard gNOI:
```
message Package { string filename = 1; string version = 2; bool activate = 3; }
```

Tarana G1 actual (from HAR):
```
message Package {                // field 1 of SetPackageRequest
  string filename = 1;
  // fields 2–4: unknown / unused
  bool activate = 5;             // ⚠ NOT field 3
  VersionInfo version_info = 6;  // ⚠ extra field, not in standard gNOI
}

message VersionInfo {
  string version = 1;            // same filename string
  int32 method = 2;              // observed value: 10
}
```

Raw hex (80 bytes total = 5 gRPC header + 75 protobuf):
```
00 0000004a              # gRPC: uncompressed, 74 bytes
0a 48                    # field 1, len 72 (SetPackageRequest.package)
  0a 23                  # field 1, len 35 (Package)
    0a 1f                #   field 1, len 31 (filename)
      5359532e...        #     "SYS.A3.R10.XXX.3.622.005.00.tbn"
    28 01                #   field 5, varint 1 (activate = true)
  32 21                  # field 6, len 33 (VersionInfo)
    0a 1f                #   field 1, len 31 (version string)
      5359532e...        #     "SYS.A3.R10.XXX.3.622.005.00.tbn"
    10 0a                #   field 2, varint 10 (method?)
```

#### SetPackageRequest.hash protobuf (msg 2)

**Identical** to the PutRequest.hash sent during File/Put:
```
field 3 (HashType) {
  field 1: 3             // MD5
  field 2: <16 bytes>    // same digest
}
```

---
