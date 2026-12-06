# Network Provisioner

Use this file for repository-wide agent instructions. `CLAUDE.md` links to this file.
The provisioner detects VLAN-isolated devices and applies firmware and config through vendor handlers. The Lenovo ThinkPad Yoga 11e host serves a touchscreen web UI on port 8080.

## North star

All work serves the [Treehouse north star](https://github.com/sixtyops/treehouse-architecture/issues/4284): systems run safely without tending, problems resolve without customer-visible faults, and field work needs no technical knowledge. Judge each change by whether it removes a human step or a customer-visible failure. A router change needs a plan approved by a human.

## Real-target lab boundary

Targets: Tachyon, Cambium, MikroTik, and Tarana operator bench radios in `bench-evidence/`, reached through the Lenovo ThinkPad Yoga 11e kiosk host. Paths: `provisioner/handlers/**`, `provisioner/firmware_sources/**`. Operator-run test: `docs/live-testing-sop.md`; agents do not run it. Evidence: `bench-evidence/`. See [real-target-labs](https://github.com/isolson/personal-processes/blob/main/docs/real-target-labs.md). PR evidence line: `Bench: <SHA> | <target> | <versions> | <path or scenario> | PASS | <log link>`.

## Agent rules

These rules match `AGENT_LOOP_REPO_RULES` in `dev-host/config/network-provisioner-loop.env`. They apply to loop and worker agents. Follow `AGENTS.md` and its `CLAUDE.md` symlink. Work on source code, redacted fixtures, docs, and local tests. Keep pytest and CI green and code compatible with Python 3.11.

### Must not touch

- Do not change `/etc/provisioner/config.yaml` or systemd units.
- Do not access live provisioning hardware or call live device APIs.

### Must not do

- Do not run `scripts/deploy.sh`. Deploys and real-hardware tests are operator work.
- Loop agents do not run SSH commands. An interactive agent may SSH to the provisioner host only when the operator asks in that session. Read the current state first and read it back after each change.
- The feature owner merges after a clean review and green CI. Workers never merge. Never cancel a CI run. A merge never approves a deploy or release.
- Never echo, log, commit, or pass as a command-line argument a secret: device passwords, `MIKROTIK_ZTP_API_KEY`, bootstrap password or onboarding passphrase, RADIUS secrets, keys, tokens, or PSKs. Inject via environment or stdin. Extract only the needed credential response field; confirm presence by length or mask.
- Store a shared or fetched secret only in a gitignored `.context/*.env` file with mode `600`. Never store secrets in memory or the transcript. If one leaks, scrub reachable artifacts (task outputs, `/tmp`, history) and report what leaked and where without repeating its value. Never rotate fleet-wide MikroTik bootstrap or onboarding secrets.
- Never put a secret or device default in a template. Never write a device default. Never take a config value from chat, a screenshot, or a single field export, or guess a device API endpoint. Every template or handler value must trace to a committed, redacted bench-evidence fixture. Keep raw HAR files and device backups out of git; secure host location: `/var/lib/provisioner/bench-evidence/`.

### Stop and label agent:needs-human if

- The issue needs real hardware, new bench evidence, a deploy, host access, or a change to a protected file above. The operator tests on real hardware when possible.

State any required host config change in the PR.

## Commands

Install CI dependencies with `pip install -e ".[dev,web,snmp]"`. CI tests Python 3.11 and 3.13.

```bash
pytest
python scripts/check_docs.py
python scripts/check_templates.py
python scripts/check_bench_evidence.py --all --repo-only
```

Safety CI also runs pinned checks: `gitleaks git --log-opts="<base>..<head>" --redact --no-banner --exit-code 1 .`, `actionlint -color`, `zizmor --min-severity high .github/workflows/`, and `pip-audit --requirement requirements.txt --progress-spinner off`.

## Python 3.11 floor

The host runs Python 3.13; supported floor is 3.11. Do not use PEP 695 type or generic syntax, `itertools.batched`, or `typing.override`. CI runs 3.11 and 3.13; there is no transpile step.

## Writing rule

Write issue and PR titles and bodies, PR and issue comments, review-thread replies, commit messages, sign-off packets, bot status comments, and new or changed code comments and docstrings in plain words. Put the bottom line first and cut filler. Do not rewrite existing comments. An agent starting a worker puts this rule in the worker prompt. Claude agents load `ai-copywriter`; other agents apply this rule directly.

## Scoped directory instructions

Read the nearest directory `AGENTS.md` before changing files in that directory.

| Directory | Instructions |
| --- | --- |
| `provisioner/` | [AGENTS.md](provisioner/AGENTS.md) |
| `provisioner/firmware_sources/` | [AGENTS.md](provisioner/AGENTS.md) |
| `configs/` | [AGENTS.md](configs/AGENTS.md) |
| `provisioner/web/` | [AGENTS.md](provisioner/web/AGENTS.md) |
| `image/` | [AGENTS.md](image/AGENTS.md) |
| `systemd/` | [AGENTS.md](image/AGENTS.md) |
| `tests/` | [AGENTS.md](tests/AGENTS.md) |
| `bench-evidence/` | [AGENTS.md](tests/AGENTS.md) |

Reviewers and owners use the [safety and bench checks](https://github.com/isolson/agentic-processes/blob/master/docs/safety-and-bench-checks.md) for bench, safety-gate, deploy, and test work.
