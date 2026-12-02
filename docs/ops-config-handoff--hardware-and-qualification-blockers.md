# Ops configuration handoff for the bench provisioner

## Hardware and qualification blockers

- Ops maps the alias `hEX S` to RB760iGS. Our unit is E60iUGS ARM. Add an exact
  E60iUGS profile and disambiguate the alias before any Ops-generated import.
- RB960PGS / hEX PoE has a validated physical-port profile and business-router
  defaults upstream. That is not evidence that all three requested roles pass
  this provisioner's end-to-end workflow.
- Both RB5009 profiles are marked `bench_validated: false` upstream. Complete
  that validation and the requested role mappings in Ops, then capture each
  supported transition on the bench.
- The initial hEX S buttons verified simple routing/bridging only. The
  subsequent [business bench profiles](business-wired-profiles.md) implement
  business VLAN policy and advanced local management, but do not implement
  the full Ops reset, KDF, claim or infrastructure lifecycle. Keep infrastructure application unavailable until this handoff
  and the exact model/firmware evidence are in place.

Next implementation slice: an Ops executor request/manifest/status contract
with identity, source, profile and lint tests. Then add delivery/receipt and a
provisioner client against that contract. Do not add a second renderer here.
