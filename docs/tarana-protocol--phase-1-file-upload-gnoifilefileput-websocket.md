# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Firmware Update Flow (4 Phases)

### Phase 1: File Upload — `gnoi.file.File/Put` (WebSocket)

**URL**: `ws://<ip>/gnoi.file.File/Put`

| Msg # | Direction | Content |
|-------|-----------|---------|
| 0     | send      | Auth metadata (binary, 109 bytes, NO `0x00` prefix — raw header text ending with `\r\n`) |
| 1     | send      | `0x00` + gRPC frame: **PutRequest.open** (filename only, no permissions) — 41 bytes |
| 2…N   | send      | `0x00` + gRPC frames: **PutRequest.contents** (64 KB chunks) — 65546 bytes each |
| N+1   | send      | `0x00` + gRPC frame: **PutRequest.hash** (MD5, hash_type=3) — 28 bytes |
| N+2   | send      | EOS `0x01` (standalone byte, no gRPC header) |
| —     | recv      | 3 binary WS message pairs: response headers, PutResponse (filename echo), trailers `grpc-status: 0` |

#### PutRequest.open protobuf (msg 1)

```
field 1 (Details) {        // PutRequest.open
  field 1 (string): "<bare-filename>.tbn"   // remote_file — NO /tmp/ prefix
  // NO permissions field — browser omits it
}
```

Raw hex example (41 bytes total = 5 gRPC header + 36 protobuf):
```
00 00000023              # gRPC: uncompressed, 35 bytes
0a 21                    # field 1, len 33 (Details)
  0a 1f                  # field 1, len 31 (remote_file)
    5359532e41332e...    # "SYS.A3.R10.XXX.3.622.005.00.tbn"
```

#### PutRequest.contents protobuf (msgs 2…N)

```
field 2 (bytes): <65536 bytes of firmware data>   // PutRequest.contents
```

Each gRPC frame is ~65,546 bytes (5 header + 6 protobuf overhead + 65,536 data).
Chunk size is exactly **64 KB (65,536 bytes)**. Last chunk may be smaller.

#### PutRequest.hash protobuf (msg N+1)

```
field 3 (HashType) {       // PutRequest.hash
  field 1 (uint64): 3     // method = MD5 (⚠ Tarana maps 3 = MD5, not SHA512)
  field 2 (bytes): <16 bytes MD5 digest>
}
```

Raw hex example (28 bytes total = 5 gRPC header + 1 padding? + 22 protobuf):
```
00 00000016              # gRPC: uncompressed, 22 bytes
1a 14                    # field 3, len 20 (hash)
  08 03                  # field 1 = 3 (MD5)
  12 10                  # field 2, len 16
    ac22de59108d367f2f356517ec9090e1   # MD5 digest
```

---
