# Network Provisioner

Repo-wide agent instructions (`CLAUDE.md` symlinks here). The provisioner detects VLAN-isolated devices and applies firmware and config via vendor handlers; the Lenovo ThinkPad Yoga 11e host serves a touchscreen web UI on port 8080.

## North star

All work serves the [Treehouse north star](https://github.com/sixtyops/treehouse-architecture/issues/4284): systems run safely without tending, problems resolve without customer-visible faults, and field work needs no technical knowledge. Judge each change by whether it removes a human step or a customer-visible failure. Router changes need a human-approved plan.

## Octopus collaborator model

Follow [octopus.md](https://github.com/isolson/agentic-processes/blob/master/docs/octopus.md).

- Collaborators work one epic together. No coordinator, Brain, or sub-workers; no agent directs another agent.
- One sub-issue, one PR, one agent. Record your claim and file boundaries in the epic body before parallel edits.
- For actions that need a human, ask the operator in Signal from a Paseo session. Keep the question to at most 350 characters. Replies go to `$PASEO_AGENT_ID`.

  ```bash
  (cd ~/repos/agentic-processes && rust/target/release/agentd ask --question "<question or requested action>")
  ```
- No agent memory—commit durable rules to the repo.

## Real-target lab boundary

Targets: Tachyon, Cambium, MikroTik, and Tarana operator bench radios in `bench-evidence/`, via the Lenovo ThinkPad Yoga 11e kiosk host. Paths: `provisioner/handlers/**`, `provisioner/firmware_sources/**`. Operator-run test: `docs/live-testing-sop.md`; agents do not run it. Evidence: `bench-evidence/`. See [real-target-labs](https://github.com/isolson/personal-processes/blob/main/docs/real-target-labs.md). PR evidence line: `Bench: <SHA> | <target> | <versions> | <path or scenario> | PASS | <log link>`.

## Agent rules

Matches `AGENT_LOOP_REPO_RULES` in `dev-host/config/network-provisioner-loop.env`; applies to all collaborators, including loop runs. Work on source code, redacted fixtures, local tests, and (for allowed doc models) docs. Keep `pytest` and CI green and code Python 3.11-compatible.

### Must not touch

- Do not change `/etc/provisioner/config.yaml` or systemd units.
- Do not access live provisioning hardware or call live device APIs.

### Must not do

- Do not run `scripts/deploy.sh`; deploys and real-hardware tests are operator work.
- Loop runs never SSH. An interactive collaborator may SSH to the provisioner host only when the operator asks in that session; read current state before and after each change.
- Only the operator merges PRs after clean review and green CI. Agents never merge. Never cancel a CI run. A merge never approves a deploy or release.
- Never echo, log, commit, or pass as CLI args any secret: device passwords, `MIKROTIK_ZTP_API_KEY`, bootstrap password or onboarding passphrase, RADIUS secrets, keys, tokens, or PSKs. Inject via environment or stdin; extract only the needed credential response field and confirm presence by length or mask.
- Store shared or fetched secrets only in gitignored `.context/*.env` (mode `600`), never in transcripts. On leak, scrub reachable artifacts (task outputs, `/tmp`, history) and report what leaked and where without repeating the value. Never rotate fleet-wide MikroTik bootstrap or onboarding secrets.
- Never put a secret or device default in a template; never write a device default. Never take a config value from chat, a screenshot, or a single field export, or guess a device API endpoint. Every template or handler value must trace to a committed, redacted `bench-evidence/` fixture. Keep raw HAR files and device backups out of git; secure host location: `/var/lib/provisioner/bench-evidence/`.

### Stop and ask the operator if

- The issue needs real hardware, new bench evidence, a deploy, host access, or a change to a protected file above. Use the Signal command above. The operator tests on real hardware when possible.

State any required host config change in the PR.

## Writing and documentation

- **Terse GitHub text**: Keep GitHub posts, issue/PR titles and descriptions, review comments, commit messages, docs, and new or changed code comments and docstrings terse and in plain words (bottom line first, cut filler) so agents avoid bloated context—code is what matters. Do not rewrite existing comments. Claude collaborators load `ai-copywriter`; others apply this rule directly.
- **Documentation model restriction**: Only Neon (preferred), Astra, or Fable may update documentation. Lower models like Luna and Haiku must never update documentation; other models require testing first.

## Commands

Install CI dependencies with `pip install -e ".[dev,web,snmp]"`. CI tests Python 3.11 and 3.13.

```bash
pytest
python scripts/check_docs.py
python scripts/check_templates.py
python scripts/check_bench_evidence.py --all --repo-only
```

Safety CI pinned checks: `gitleaks git --log-opts="<base>..<head>" --redact --no-banner --exit-code 1 .`, `actionlint -color`, `zizmor --min-severity high .github/workflows/`, `pip-audit --requirement requirements.txt --progress-spinner off`.

## Python 3.11 floor

Host runs Python 3.13; supported floor is 3.11 (no transpile step; CI runs both). Do not use PEP 695 type/generic syntax, `itertools.batched`, or `typing.override`.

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

Reviewers and collaborators use [safety and bench checks](https://github.com/isolson/agentic-processes/blob/master/docs/safety-and-bench-checks.md) for bench, safety-gate, deploy, and test work.

## Internal documentation

Default to no new prose. Read code, callers and tests. Encode rules in code, tests or config. Track goals, plans and progress in issues or existing epics. Preserve deliverables, safety, recovery and consumer contracts for readers without source access.

Check authorized live sources. Label older evidence “last known” with source and time. Stop dependent steps on gaps or conflicts. Never infer plans from observations.

Keep SOPs only for decisions or manual steps automation leaves open. Check goals and overlap. Lead with the decision without a label. Include trigger, approval, action, stop conditions, verification and fallback. Aim below 150 words. Justify over 250 in the PR. Require Neon review when long or over 400 words.

Reduce one SOP per issue and independent PR, plus any index entry. Record keeps with evidence, without a PR. Test each new or changed SOP with two independent agents on the same offline case. Record failure prevented, misses, fixes and retests before review.
