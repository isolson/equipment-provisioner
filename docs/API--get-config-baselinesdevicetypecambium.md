# REST API & WebSocket Reference

## First-Run Setup

### GET /config-baselines?device_type=cambium

Per model family: the SM baseline tracked in git, whether it is installed on
the host and identical to the repo copy, contract lint problems (field names),
the fixture witnesses, whether `fresh->sm` is proven, and the AP and PTP
profiles installed for the family.

```json
{"device_type": "cambium", "families": [{"family": "ePMP-4K", "name": "ePMP 4K",
  "sm_baseline": {"status": "installed", "repo_path": "configs/templates/cambium/ePMP-4K/5.11.1/SM/default.json",
                  "runtime_path": "configs/templates/cambium/ePMP-4K/5.11.1/SM/default.json", "in_sync": true,
                  "lint": [], "witnesses": ["ePMP 4518 5.11.1", "ePMP 4616 5.11.1"], "fresh_sm_proven": false},
  "profiles": []}]}
```

`status` is one of `installed`, `out_of_date`, `lint_problem`, `not_installed`, `no_repo_baseline`.
