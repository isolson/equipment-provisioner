# Design: Config Resolver Contract + Snapshot Schema

## 5. Job context model

### 5.3 Backward compatibility (hard requirement) and the R1 regression tests

**Contract:** `resolve(device_type, model, JobContext())` returns exactly one
file-backed layer whose `Path` is `store.get_config_template(device_type,
model)`'s return value (or zero layers when that returns `None`), and
`as_provision_args()` passes that path through untouched. No file is opened, no
artifact is materialized, no trait consulted that could alter the result. This
makes byte-identity structural: the engine receives the identical
`(config, config_path)` pair it receives today.

R1 regression tests (this section is R1's test plan, agreed now so R1 needs no
further design):

1. **Delegation equivalence (parametrized golden test):** re-run every case in
   `tests/test_config_store.py` (Tachyon fallback gating, timestamped exports,
   alias prefix matching, Cambium legacy fallback, default/no-model cases —
   9 cases today) through `resolve(dt, model, JobContext())` and assert the
   returned layer path `==` the direct `get_config_template` result, including
   the `None` cases.
2. **Pass-through byte test:** over a fixture template tree, assert
   `as_provision_args()` returns `(None, str(path))` with the identical string
   `main.py` builds today; assert via a spy (patch `open` /
   `load_config_template`) that the template file was never *read*, and via
   mtime that it was never *rewritten* (mtime cannot detect reads).
3. **Seam test:** extend `tests/test_provision_flow.py` so a full mocked
   provision run with empty context hands the handler the same `config_path`
   as a pre-refactor control run, for a `config_after_all_firmware` vendor and
   a default-order vendor.
4. **No-new-enumeration test:** assert `provisioner/config_resolver.py` contains
   no vendor names (same grep-based guard style as epic #69's
   `test_vendor_registry.py`).

---
