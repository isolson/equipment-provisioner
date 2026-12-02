# Design: Config Resolver Contract + Snapshot Schema

## 3. Snapshot schema

### 3.4 Capture surface (R4 contract, defined here)

```python
class BaseHandler:
    supports_config_snapshot = False   # class trait

    async def capture_config_snapshot(self) -> Optional[Dict[str, Any]]:
        """Return a schema_version-1 snapshot dict, or None if unavailable.

        Implementations populate identity via snapshot_identity_paths and
        attach the vendor-native export as raw. Called only when
        supports_config_snapshot is True and the device is connected.
        """
        return None
```

Read-back plumbing that already exists and R4 will build on: Tachyon
`backup_config` / `_get_config_curl`; Cambium `get_param act=config_regular`
(CONFIRMED in `docs/cambium-config.md`); Ubiquiti Wave GET configuration
(used by the fail-closed verify path). Prior art: PRs #48/#49/#50 (issues
#44/#45/#46) prototype per-vendor "snapshot to template" buttons; R4 replaces
those with this single trait. MikroTik's `backup_config` uses
`/export hide-sensitive` — by definition it cannot carry PSKs, one more reason
MikroTik stays descoped (epic follow-up #4).

---
