# Branching & Deployment Contract

This page links to detailed topics.

`main` is the integration branch — all PRs (including the vendor-isolation refactor stories) merge there. The **`production` branch is the deploy pin**: it marks the commit running on the production host, and it is the only branch `scripts/deploy.sh` will deploy without a flag.

Use the [Live Deployment and Hardware Test SOP](live-testing-sop.md) for a
feature-branch deploy, hardware test, and rollback.

The host records what's deployed in `/opt/provisioner/.deployed-rev` (`<sha>[-dirty] <branch> <utc-timestamp>`, written by deploy.sh):

```bash
ssh serveradmin@192.168.10.50 cat /opt/provisioner/.deployed-rev
```


## The production contract

[Read this topic](BRANCHING--the-production-contract.md).

## Phase-gate promotion (refactor epics)

[Read this topic](BRANCHING--phase-gate-promotion-refactor-epics.md).

### Smoke checklist (baseline, every gate — ~15 min)

[Read this topic](BRANCHING--phase-gate-promotion-refactor-epics.md).

## Deploy guardrails

[Read this topic](BRANCHING--deploy-guardrails.md).

## Rollback

Immediately-previous deploy: `./scripts/deploy.sh --rollback` (see guardrail 3). To reach an older revision:

```bash
cd ../network-provisioner-production
git checkout <previous-good-sha>      # see .deployed-rev history / git log production
./scripts/deploy.sh --allow-branch    # detached HEAD reports branch 'HEAD', hence the flag
```


## Hotfix flow (while refactor work is in flight on main)

[Read this topic](BRANCHING--hotfix-flow-while-refactor-work-is-in-flight-on-main.md).

## Bootstrap note (2026-06-11) — one-time exception

[Read this topic](BRANCHING--bootstrap-note-2026-06-11-one-time-exception.md).
