# Epic: Config Resolution & Provisioning Profiles

This page links to the detailed topics.

> Status: Proposed · Tracking: issue #112 · Stories: #113–#120 · Prerequisite: epic #69 Phase 1 (`docs/epic-vendor-isolation-refactor.md`)


## Goal

[Read this topic](epic-config-resolution--goal.md).

## R0 design corrections (2026-08-21 — PR #123 reviewed & verified against code)

[Read this topic](epic-config-resolution--r0-design-corrections-2026-08-21-pr-123-reviewed-verified-against-code.md).

## Design principles

[Read this topic](epic-config-resolution--design-principles.md).

## Stories

[Read this topic](epic-config-resolution--stories.md).

## Hardware / vendor / external follow-ups (decisions the repo cannot make — do NOT guess in PRs)

[Read this topic](epic-config-resolution--hardware-vendor-external-follow-ups-decisions-the-repo-cannot-make-do-not-guess-in-prs.md).

## Definition of done


- R0–R5 merged and CI-green (3.9); no-selection path byte-identical to pre-epic behavior; kiosk flow verified on the touchscreen; per-vendor replacement paths individually bench-verified before production enablement; zero regressions in epic #69's `test_vendor_registry.py` contract.
