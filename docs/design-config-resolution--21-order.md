# Design: Config Resolver Contract + Snapshot Schema

## 2. Layer precedence

### 2.1 Order

```
base template  →  role overlay  →  replacement overlay
(lowest)                              (highest, later wins)
```

- **Base**: exactly today's `get_config_template()` result (model → alias →
  default → trait-gated fallback → legacy).
- **Role overlay**: site-role deltas (tower vs home/business), file-backed (§2.3).
- **Replacement overlay**: identity fields inherited from a predecessor's
  snapshot — *generated* from the snapshot's identity block via the handler's
  `snapshot_identity_paths` trait, never hand-authored (§2.5). Highest precedence
  because a replacement's identity (SSID/PSK, static IP, PTP side) must win over
  any role default.
