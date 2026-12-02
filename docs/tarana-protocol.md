# Tarana G1 gRPC-Web / gNOI Protocol Reference

This page links to the detailed topics.

Store new Tarana captures by following the
[Bench Evidence SOP](BENCH_EVIDENCE.md). Keep raw HAR and device backup files
in the secure bench evidence directory.

> **Source**: HAR captures from the Tarana G1 web UI during a firmware update
> session on 2026-01-30. Device IP `169.254.100.1`, firmware upgraded from
> `SYS.A3.R10.XXX.3.611.002.00` to `SYS.A3.R10.XXX.3.622.005.00`.

---


## Transport Overview

[Read this topic](tarana-protocol--transport-overview.md).

## Authentication

[Read this topic](tarana-protocol--authentication.md).

### Factory default credentials

[Read this topic](tarana-protocol--authentication.md).

## Firmware Update Flow (4 Phases)

[Read this topic](tarana-protocol--firmware-update-flow-4-phases.md).

### Phase 2: Package Install — `gnoi.system.System/SetPackage` (WebSocket)

[Read this topic](tarana-protocol--phase-2-package-install-gnoisystemsystemsetpackage-websocket.md).

### Phase 1: File Upload — `gnoi.file.File/Put` (WebSocket)

[Read this topic](tarana-protocol--firmware-update-flow-4-phases.md).

### Phase 1: File Upload — `gnoi.file.File/Put` (WebSocket)

[Read this topic](tarana-protocol--phase-1-file-upload-gnoifilefileput-websocket.md).

## gNMI Polling Patterns (Background)

[Read this topic](tarana-protocol--gnmi-polling-patterns-background.md).

## Firmware Bank Layout (A/B scheme)

[Read this topic](tarana-protocol--firmware-bank-layout-ab-scheme.md).

### Post-reboot state fields

[Read this topic](tarana-protocol--firmware-bank-layout-ab-scheme.md).

## Device Identity


| gNMI Path | Example |
|-----------|---------|
| `/system/state/hostname` | `S197A1252300723` (= serial number) |
| `/system/state/role` | `rn` (Remote Node) or `bn` (Base Node) |
| `/platform/components/component[name=sys]/state/serial-no` | `S197A1252300723` |
| `/platform/components/component[name=sys]/state/software-version` | `SYS.A3.R10.XXX.3.622.005.00` |
| `/platform/components/component[name=sys]/state/firmware-version` | `CBL.A3.R10.XXX.3.901.000.00` |
| `/platform/components/component[name=digboard]/state/serial-no` | `M228A1252300215` |

---


## Known Issues

[Read this topic](tarana-protocol--known-issues.md).
