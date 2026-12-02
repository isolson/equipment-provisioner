# Epic: Contribution Readiness (governance + hard-blocking conformance gates)

## Recommended sequence

```
Phase A:  A1   A2                         (parallel, land first)
Phase B:  B1 ──► B2                        (B1 keystone; references C-gate commands)
Phase C:  C1   C2   C3   C4                (parallel; C3 coordinates with isolation S1)
              └────────────┴──► C5 (capstone, requires C1–C4 + isolation S0 green)
```

- **Phase A** is pure governance — zero risk, immediate public-repo hygiene win.
- **Phase B** makes the rules discoverable; B1 is the keystone everything links to.
- **Phase C** makes them mechanical; C1/C2/C4 are independent, C3 no longer waits on isolation-S1 (landed — PR #122), C5 is the capstone that requires the isolation epic's S0 (landed — PR #84) to be promoted to a required check.
