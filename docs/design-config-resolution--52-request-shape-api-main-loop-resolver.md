# Design: Config Resolver Contract + Snapshot Schema

## 5. Job context model

### 5.2 Request shape (API → main loop → resolver)

Extend the existing `ProvisionRequest` (`web/api.py:54`) with flat optional
fields, matching its current style (`operator_id` precedent):

```python
class ProvisionRequest(BaseModel):
    port_number: int
    custom_password: Optional[str] = None
    custom_username: Optional[str] = None
    skip_firmware: bool = False
    skip_config: bool = False
    config_override: Optional[Dict[str, Any]] = None
    operator_id: Optional[int] = None
    # New (R1/R5) — absent in old clients, so requests are wire-compatible:
    role: Optional[str] = None
    replacement_snapshot_id: Optional[str] = None
```

Flow: `POST /api/provision` → `_run_provisioning` → `_provision_port_device`
builds `JobContext(role=req.role, replacement_snapshot_id=req.replacement_snapshot_id)`
→ `config_resolver.resolve(device_type, fingerprint.model, job_context)`.

Pre-existing observation, for the record: `ProvisionRequest.config_override`
(`web/api.py:61`) is a dead field — accepted by the model, consumed nowhere.
This design does not repurpose it (its name invites confusion with both the
resolver's overlays and the MAC device-override pass); removal or reuse is left
to R1's discretion.

**Auto-provision path** (`_run_port_provisioning`, no request object) constructs
`JobContext()` — the empty default. R2's kiosk flow will let the operator park a
pending selection on a port *before* provisioning starts (the three-button
screen); that pending selection lives in port state (like today's
`_credential_overrides` port-keyed dict) and is consumed into the `JobContext`
when the job launches. Whether auto-provision should *pause* awaiting a
selection instead of running the default job is R2's UX decision (D4) — the
resolver contract is indifferent.

The snapshot picker never asks the operator for a vendor: candidates are
filtered by the *detected* `device_type` (+ model-family via the existing alias
traits), preserving the epic's "never spell a vendor name" rule.
