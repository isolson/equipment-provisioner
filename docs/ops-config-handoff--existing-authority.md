# Ops configuration handoff for the bench provisioner

## Existing authority

- [MikroTik provisioning contract](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/docs/operations/mikrotik-provisioning-contract.md): trusted source commit, exact validated hardware profile, two preflights, full import, readback and credential-bearing file removal.
- [Infrastructure lifecycle](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/architecture/50-infra-ztp.md): git intent owns desired state; NetBox is current-known inventory. Serial-bound spare states differ from authenticated site-slot claims.
- [Hardware profiles](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/netbox/mikrotik_models.yaml): reuse this table through Ops; do not infer ports from model marketing names.
- [Business router standard](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/docs/operations/business-router-standard.md) and [business switch standard](https://github.com/sixtyops/treehouse-architecture/blob/0121b9ccc7a13fc2627a8f5deaa091b241465552/architecture/48-business-switch.md): business policy includes VLANs 10/20/40/70. The switch document currently targets Cisco; the requested MikroTik implementation needs an explicit profile.
