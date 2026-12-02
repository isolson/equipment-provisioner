# Epic: Config Resolution & Provisioning Profiles

## Goal

The provisioner today answers "where does this device's config come from?" with "the one static template for this model." This epic replaces that with a **config resolver** choosing composable layers — **base template → site-role overlay → replacement overlay** — layered by a shared merge utility the resolver introduces (**R0 correction, review-verified:** the repo has no central template deep-merge today — the only one is internal to the Tachyon handler; Cambium merges device-side), adding:

1. **Roles:** some equipment configures for tower sites, some for business/home (also subsumes the planned infra-ZTP routing split).
2. **Replacement flows:** a new AP inherits its predecessor's SSID/key; a new PTP radio inherits its side's identity (static IP/subnet, DHCP vs OSPF) — all vendors where applicable.
3. **An operator UI that never requires spelling a vendor name:** plug in → auto-detected → three big buttons (New Home/Business · New Tower · Replacement).

**Explicitly not a rewrite.** The provisioning engine, handlers, fingerprinting, and kiosk stack stay. The audit (`docs/ARCHITECTURE_ISOLATION_REVIEW.md`) shows the engine is vendor-neutral and behaviorally sound; the recurring cross-vendor breakage comes from registry duplication, which epic #69 is eliminating. This epic adds one new layer *upstream* of handlers; handlers apply whatever config they're given, unchanged.
