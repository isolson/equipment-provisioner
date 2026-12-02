# Tarana G1 gRPC-Web / gNOI Protocol Reference

## gNMI Polling Patterns (Background)

The web UI runs these queries concurrently at different intervals:

| Interval | Request Size | gNMI Paths | Response Size |
|----------|-------------|------------|---------------|
| ~2s      | 93 B        | `/connections/connection[id=0]/state`, `/radios/radio[id=0]/state`, `/radios/radio[id=1]/state` | ~5.3 KB |
| ~5s      | 199 B       | `/radios/global/state`, `/radios/regulatory/state`, `/radios/radio[id=*]/state/change-reason-message` | ~1.2 KB |
| ~15s     | 63 B        | `/system/alarms/alarm[id=*][status=raised]` | ~1.3 KB |
| ~15s     | 158 B       | `/platform/components/component[name=sys]`, `component[name=digboard]`, `/system`, `/platform/components` | ~20 KB |
| On-demand| 17 B        | `/system` (full tree) | ~13.6 KB |

---
