# Vendor isolation: current architecture

## What still needs care

- Detection signatures, probes and model extraction remain in `fingerprint.py`.
  Preserve probe order and confidence weights. Registry consolidation did not
  make detection changes automatically safe.
- Evolution Digital intentionally bypasses ordinary handler dispatch for its
  passive cross-port workflow. MikroTik netinstall/BOOTP and OUI gates are
  intentional hardware-specific paths. Preserve these exceptions.
- Shared engine, credential schema, UI and deployment changes can affect every
  vendor. Forward credential models as a whole internally; do not add another
  hand-maintained field list that silently drops a new secret.
- Family templates are shared assets. A directory named after a model is not
  enough to make the resolver select it. Use the registered family and test the
  actual `ConfigStore` resolution. Model-specific policy belongs in the handler
  when members of one family need different values.
- Hardware/API behavior still needs real-device evidence. A passing unit test
  cannot prove AP association, management VLAN DHCP, traffic or power-cycle
  persistence. Qualification is scoped to model, firmware, role and transition.

The bench exposed both remaining risks: TNA-302 resolves through `TNA-301-302`,
and Cambium 4518/46xx share `ePMP-4K` while requiring different scan masks.
See the dated [reconciliation record](RECONCILIATION_2026-09-10.md) and
[Cambium validation](cambium-validation-2026-09-10.md).

## Required regression coverage

`tests/test_vendor_registry.py` checks registration consistency and add/remove
behavior. `tests/test_vendor_golden.py` locks the derived values and probe
ordering. Handler property, provision-flow, fingerprint and field-ownership
tests protect behavior. Run the complete suite plus the documentation,
Python 3.9, template and committed-evidence gates before promotion.

For a model-family change, cover both the changed model and an existing sibling
with different capabilities. For a credential change, test the path from config
through setup/manager construction to the handler, not just direct handler
construction. Preserve factory-reset evidence separately from recovery runs.

This architecture reduces the chance that adding hardware breaks existing
hardware. It does not justify a guarantee of no regressions.
