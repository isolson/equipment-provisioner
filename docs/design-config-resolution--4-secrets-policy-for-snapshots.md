# Design: Config Resolver Contract + Snapshot Schema

## 4. Secrets policy for snapshots

Aligned with CLAUDE.md "Secrets & Private Data" and AGENTS.md §9. Rules,
enforceable in R3/R4 code review:

1. **At rest:** snapshots live only under the data dir — proposed
   `/var/lib/provisioner/snapshots/` — directory `0700`, files `0600`, owned by
   the service user. Never in git (repo `configs/` and the data repo's template
   tree are for templates, not snapshots), never synced by `deploy.sh` (which
   touches `/opt/provisioner/` code only). The inverse also holds: nothing
   under `configs/templates/**` — base templates *or* role overlays — may ever
   contain a secret (§2.2 rule 2); secrets exist only in snapshots and
   job-scoped resolved artifacts inside the data dir.
2. **API:** list and get endpoints return metadata + redacted identity per the
   §3.3 map — `psk` and `raw.content` never leave the server. The full document
   is read server-side only, at resolve/apply time. (Precedent: the credentials
   endpoint at `web/api.py:864` already returns `has_password: true` instead of
   values.)
3. **UI:** the replacement picker shows SSID, hostname, model, capture date, and
   a `PSK stored` badge. No reveal affordance in v1 (product may add an
   authenticated reveal later — open decision D6).
4. **Logs and job records:** log snapshot `id` and public identity fields only.
   The composed config artifact (§1.3) contains secrets when a replacement
   overlay injected a PSK — it gets the same `0600` + delete-after-job handling,
   and its *contents* are never logged (today's engine logs key counts and
   paths, not payloads — keep it that way).
5. **Bench host exposure:** the provisioner's web UI has no authentication and
   the host sits on the bench network. Storing customer PSKs there is a real
   policy decision, not a technical one — **product sign-off required** (epic
   follow-up #8), including retention (proposal: keep the latest N snapshots per
   serial, prune on capture; N and any max-age set by product — D5).
6. **Development discipline:** never echo snapshot contents in debugging or
   transcripts; use lengths/masks. Template examples in docs and tests use
   obvious fakes only.

---
