# Host Setup

## systemd capabilities

`provisioner-web.service` runs as `root` but with a restrictive `CapabilityBoundingSet`. Two non-obvious capabilities are required:

| Capability | Why |
| ---------- | --- |
| `CAP_NET_BIND_SERVICE` | Spawned `netinstall-cli` binds UDP/67 (BOOTP). Without this, even root can't bind — the BOOTP path fails with "Permission denied", which is confusing under `User=root`. |
| `CAP_SETUID`, `CAP_SETGID` | Display wake uses `sudo -u kiosk env DISPLAY=:0 xset …` to drive the kiosk's X server. Without these in the bounding set, sudo's `setuid()` call fails silently and wake-on-device-connect falls back to backlight-only (which doesn't actually turn the panel back on). |

If you edit the unit, keep both lines:

```ini
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_SYS_RAWIO CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
```

(`CAP_SETUID`/`SETGID` go in the bounding set only — sudo gets them via its setuid bit, it just needs the bounding set to permit the elevation.)
