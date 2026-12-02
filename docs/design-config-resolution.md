# Design: Config Resolver Contract + Snapshot Schema

This page links to the detailed topics.

> Status: R0 deliverable · Tracking: issue #113 (part of epic #112) · Companion docs:
> `docs/epic-config-resolution.md` (epic; ships in PR #121 — link dangles until it merges),
> `docs/ARCHITECTURE_ISOLATION_REVIEW.md`
> (vendor-touchpoint map), `docs/epic-vendor-isolation-refactor.md` (epic #69),
> `docs/HANDLER_DEVELOPMENT.md` (handler properties and class traits).
>
> This document describes the resolver contract. Shared Cambium field-export
> handling is implemented in the runtime catalog and Cambium handler. Anything
> the repo cannot answer is flagged in §6.7
> ("Hardware follow-ups") and §7 ("Open decisions") — per the epic's rule, none of
> those cells are guessed.


## Scope and non-goals

[Read this topic](design-config-resolution--scope-and-non-goals.md).

## 1. The resolver seam

### 1.1 Where config selection happens today (call-path trace)

[Read this topic](design-config-resolution--11-where-config-selection-happens-today-call-path-trace.md).

### 1.2 The `ConfigResolver` contract

[Read this topic](design-config-resolution--12-the-configresolver-contract.md).

### 1.3 Composing layers into what the engine already accepts

[Read this topic](design-config-resolution--13-composing-layers-into-what-the-engine-already-accepts.md).

## 2. Layer precedence

### 2.1 Order

[Read this topic](design-config-resolution--21-order.md).

### 2.2 Merge semantics (one shared rule)

[Read this topic](design-config-resolution--22-merge-semantics-one-shared-rule.md).

### 2.3 Role overlay file layout

[Read this topic](design-config-resolution--23-role-overlay-file-layout.md).

### 2.4 Interaction with full-export templates

[Read this topic](design-config-resolution--24-interaction-with-full-export-templates.md).

### 2.5 Interaction with mode templates

[Read this topic](design-config-resolution--25-interaction-with-mode-templates.md).

### 2.6 Existing implicit layers, unchanged

[Read this topic](design-config-resolution--26-existing-implicit-layers-unchanged.md).

## 3. Snapshot schema

### 3.1 Purpose and versioning

[Read this topic](design-config-resolution--31-purpose-and-versioning.md).

### 3.2 Document schema

[Read this topic](design-config-resolution--32-document-schema.md).

### 3.3 Field-level redaction map

[Read this topic](design-config-resolution--33-field-level-redaction-map.md).

### 3.4 Capture surface (R4 contract, defined here)

[Read this topic](design-config-resolution--34-capture-surface-r4-contract-defined-here.md).

## 4. Secrets policy for snapshots

[Read this topic](design-config-resolution--4-secrets-policy-for-snapshots.md).

## 5. Job context model

### 5.1 Model

`JobContext` (§1.2): `role: Optional[str]`, `replacement_snapshot_id:

### 5.2 Request shape (API → main loop → resolver)

[Read this topic](design-config-resolution--52-request-shape-api-main-loop-resolver.md).

### 5.3 Backward compatibility (hard requirement) and the R1 regression tests

[Read this topic](design-config-resolution--53-backward-compatibility-hard-requirement-and-the-r1-regression-tests.md).

## 6. Per-vendor identity-field mapping

[Read this topic](design-config-resolution--6-per-vendor-identity-field-mapping.md).

### 6.1 Cambium (ePMP) — flat `device_props` keys

[Read this topic](design-config-resolution--61-cambium-epmp-flat-deviceprops-keys.md).

### 6.1 Cambium (ePMP) — flat `device_props` keys

[Read this topic](design-config-resolution--6-per-vendor-identity-field-mapping.md).

### 6.7 Hardware follow-ups (do NOT implement from this table — verify first)

[Read this topic](design-config-resolution--67-hardware-follow-ups-do-not-implement-from-this-table-verify-first.md).

### 6.2 Tachyon TNA — nested JSON export

[Read this topic](design-config-resolution--62-tachyon-tna-nested-json-export.md).

### 6.3 Ubiquiti — Wave vs AirOS (`_api_style`)

[Read this topic](design-config-resolution--63-ubiquiti-wave-vs-airos-apistyle.md).

## 6.8 Cambium field-export profiles (family baselines)

[Read this topic](design-config-resolution--68-cambium-field-export-profiles-family-baselines.md).

## 7. Open decisions

[Read this topic](design-config-resolution--7-open-decisions.md).
