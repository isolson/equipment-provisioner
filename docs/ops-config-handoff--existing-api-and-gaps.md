# Ops configuration handoff for the bench provisioner

## Existing API and gaps

The reviewed [router](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/treehouse-ops/api/app/routers/provisioning.py),
[schemas](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/treehouse-ops/api/app/schemas/provisioning.py), and
[service](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/treehouse-ops/api/app/services/provisioner.py) implement:

| Route | Current source behavior |
| --- | --- |
| `POST /provisioning/configs/generate` | Synchronous generation from `device_name` and optional `template_name` |
| `GET /provisioning/configs` | List generation records; name filters are substring matches |
| `GET /provisioning/configs/{config_id}` | Return detail, including full config text |
| `GET /provisioning/configs/{config_id}/download` | Download the stored render |

These routes require an API key. The service uses NetBox context, stores the
full render in its database and output directory, and dispatches site-router,
distribution-switch and radio context builders. This is not yet the full
intent-driven bench contract. The request lacks physical identity, installed
firmware, requested lifecycle state, hardware-profile revision and trusted
source binding. The reviewed generation path does not invoke the contract's
lint/preflight or implement single-use artifact delivery and a verification
receipt. Route existence in source does not establish live deployment readiness.

Do not poll the config list for the newest matching name and apply it. Bind a
job to an exact device and immutable render ID. Poll job status only; fetching
a configuration must not itself reset, enroll or configure a device.
