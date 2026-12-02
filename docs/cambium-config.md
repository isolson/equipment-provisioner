# Cambium ePMP Config API Reference

This page links to the detailed topics.

Store and review new Cambium captures by following the
[Bench Evidence SOP](BENCH_EVIDENCE.md). The endpoint notes below are derived
from hardware captures; raw files belong in the secure bench evidence
directory.

> **WARNING TO AI AGENTS AND DEVELOPERS**: Do NOT guess or assume Cambium API
> behavior. Every endpoint in this document is labeled CONFIRMED or UNCONFIRMED.
> If an endpoint is UNCONFIRMED, do NOT write code that uses it until it has been
> verified against an actual device using browser dev tools or curl. Cambium's
> web API is undocumented and varies by firmware version. Getting it wrong wastes
> deployment cycles.


## Authentication


All API calls require an authenticated session. Login returns a `stok` token
and sets a session cookie.

### Login — CONFIRMED

```
POST /cgi-bin/luci
Content-Type: application/x-www-form-urlencoded
Cookie jar: -c /tmp/cookies.txt

username=<device-user>&password=<device-password>
```

Response (HTML with embedded token):
```
stok token is extracted from redirect URL: /cgi-bin/luci/;stok={stok}/...
```

Session cookie: `sysauth_{ip}_{port}={session_id}`

---


## Endpoints

[Read this topic](cambium-config--endpoints.md).

### config_import — Upload and apply config file (JSON or TAR) — CONFIRMED

[Read this topic](cambium-config--endpoints.md).

## Field deployment exports

[Read this topic](cambium-config--field-deployment-exports.md).

## When to Use Which Endpoint

[Read this topic](cambium-config--when-to-use-which-endpoint.md).

## How Config Apply Works (current implementation)

[Read this topic](cambium-config--how-config-apply-works-current-implementation.md).

### Full config file (config_import path)

[Read this topic](cambium-config--how-config-apply-works-current-implementation.md).

## Certified ePMP PTP family link profiles

[Read this topic](cambium-config--certified-epmp-ptp-family-link-profiles.md).

## How Config Verify Works

[Read this topic](cambium-config--how-config-verify-works.md).

## Key Categories

[Read this topic](cambium-config--key-categories.md).

### Settable via set_param (CONFIRMED)

[Read this topic](cambium-config--key-categories.md).

## Adding New Config Properties


1. Find the `device_props` key name (browser dev tools on Cambium web UI)
2. Add it to the JSON config template file
3. `config_import` with `skipIllegal=1` will apply it if settable, skip if not
4. If you need to set it individually (not via file upload), confirm it works
   with `set_param` and add to the "Settable" table above
5. Update this document

---


## Firmware Upload


See `provisioner/handlers/cambium.py` — firmware uses `/admin/flashops`
endpoint with multipart upload. This is separate from config.

---


## Debugging Tips


- Always check `journalctl -u provisioner -f` during provisioning
- `config_import` logs success state and error presence, not response secrets
- The apply-status poll logs progress and final `applyFinished` state
- `set_param` failures log error presence, not response values
- Use `curl` directly on the provisioner to test endpoints in isolation
- To capture new endpoint behavior, export a HAR file from browser dev tools

---


## Confirmation Log

[Read this topic](cambium-config--confirmation-log.md).

## Dual-bank firmware update (issue #58)

[Read this topic](cambium-config--dual-bank-firmware-update-issue-58.md).

### First pass — first-bank flash

[Read this topic](cambium-config--dual-bank-firmware-update-issue-58.md).

## Secret and account acceptance — confirmed 2026-09-10

[Read this topic](cambium-config--secret-and-account-acceptance-confirmed-2026-09-10.md).

## SM scan-width policy (2026-09-10)

[Read this topic](cambium-config--sm-scan-width-policy-2026-09-10.md).

### SM security and management policy correction — 2026-09-11

[Read this topic](cambium-config--sm-scan-width-policy-2026-09-10.md).

## Installer account standard — all Cambium models

[Read this topic](cambium-config--installer-account-standard-all-cambium-models.md).
