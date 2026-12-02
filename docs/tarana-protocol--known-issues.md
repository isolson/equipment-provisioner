# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Known Issues

1. **HTTP 200 on auth failure** — always check `Grpc-Status` header before body.
2. **Hash type 3 = MD5** — contradicts standard gNOI enum (3 = SHA512).
   Always send 16-byte MD5 digest with type 3 for Tarana.
3. **Non-standard SetPackage proto** — `activate` is at field 5, not field 3.
   Extra `VersionInfo` block at field 6 is required.
4. **Version strings are exact** — `SYS.A3.R10.XXX.3.622.005.00` must match
   verbatim between firmware filename (minus `.tbn`) and bank query result.
5. **Filename is bare** — `SYS.A3...tbn`, not `/tmp/SYS.A3...tbn`.
6. **WebSocket auth is binary** — first WS message must be binary (opcode 2),
   not text (opcode 1), containing the credential headers.
7. **WebSocket gRPC data frames need `0x00` prefix** — unlike gRPC-web over
   HTTP POST (5-byte header), the `grpc-websockets` protocol prepends `0x00`
   before each gRPC frame. Missing this byte causes "Cannot write to closing
   transport" as the server rejects the malformed frames.
8. **Auth metadata needs trailing `\r\n`** — the metadata string must end with
   `\r\n` after the last header line (109 bytes total for default creds).
9. **Server responses are binary pairs** — the server sends each gRPC frame
   split across two WebSocket binary messages (5-byte header, then payload).
   There are no TEXT WebSocket frames in the response.
10. **Source-IP bind is not enough on the bench Pi** — `port_manager` configures
    `169.254.100.2/24` on every per-port VLAN sub-interface (`eth0.1991` ..
    `eth0.1996`), creating six overlapping routes for `169.254.100.0/24`. The
    kernel resolves a destination of `169.254.100.1` by picking whichever
    interface matches first (typically `eth0.1991`), so aiohttp's
    `local_addr=` does not determine the egress VLAN — packets to a Tarana on
    any port other than port 1 silently go out on the wrong VLAN and are
    dropped.

    The handler binds each outbound socket to the device's VLAN sub-interface
    via `SO_BINDTODEVICE` (`_make_vlan_bound_connector` in
    `provisioner/handlers/tarana.py`), which pins egress per-socket and works
    under concurrent multi-port provisioning. Requires `CAP_NET_RAW`; the
    service runs as root.

    Diagnostic check if you suspect it's regressed:
    ```
    ip route get 169.254.100.1 from 169.254.100.2
    ```
    should show `dev eth0.199N` matching the port the Tarana is plugged into
    — if it reports a different sub-interface, the kernel is routing to the
    wrong VLAN and any source-IP-only bind will fail.
