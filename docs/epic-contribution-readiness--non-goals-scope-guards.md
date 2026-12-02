# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Non-goals (scope guards)

- **Not** building the registry-consistency test or `VendorSpec` registry — those are the isolation epic's. This epic *depends on* and *promotes* them.
- **Not** restating architecture standards — `AGENTS.md` is canonical; `CONTRIBUTING.md` links, never duplicates.
- **Not** automating hardware behavior — there is no simulator. Vendor/model PRs carry a **manual hardware-verification report** (a template section); CI enforces structure/conformance, humans attest hardware.
- **Not** reformatting the existing tree to satisfy new linters in one mega-PR — C1 lands the gate; any pre-existing violations are fixed in the same PR or a tracked, narrowly-scoped cleanup, not smuggled into feature PRs.

---
