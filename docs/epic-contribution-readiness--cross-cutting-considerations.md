# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Cross-cutting considerations

1. **Hardware can't be CI-tested.** Pure-logic areas (fingerprint, firmware parsing, config deep-merge, port state, provision flow) *must* ship tests using the existing `SpyHandler` (`tests/conftest.py`) and the hand-rolled HTTP-stub pattern (`tests/test_mikrotik_contract.py` `_StubSession`/`_StubResponse`); `provisioner/handlers/mock.py` is the reference handler shape. Hardware behavior is covered by the PR's verification report.
2. **Python 3.9 target.** New gate scripts must themselves be 3.9 (`Optional[...]`/`Dict[...]`, no `match`, no `X | Y`). The py3.9 gate (C2) is *additive* to "CI runs on 3.9": it AST-scans **all** modules incl. tests and unimported code, which a runtime suite misses.
3. **CI is the only safety net.** Gates should be small, fast, dependency-light Python scripts under `scripts/` that are runnable **locally and identically in CI**, so the `CONTRIBUTING.md` "run before you PR" block reproduces CI exactly.
4. **Don't fight the isolation epic mid-flight.** The isolation refactor will move registries around. The isolation **gate** (C3) targets `base.py`/shared *flow* (vendor brand strings), which is stable; the **consistency** check stays owned by isolation-epic S0. Sequence C5 (make-required) after S0 lands so we promote the real test, not a stub.
5. **Two-path deploy.** No gate should assume `/opt` vs `/var/lib/provisioner/repo/` layout; template validation (C4) runs against the in-repo `configs/templates/` tree only. (See `AGENTS.md` §6 / `CLAUDE.md`.)
6. **Public repo hygiene.** `SECURITY.md` must state: no credentials in code/fixtures/templates (use `/var/lib/provisioner/secrets/`), no firmware binaries in PRs, private disclosure path.

---
