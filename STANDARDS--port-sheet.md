# Network Provisioner Development Standards

## 3. User Interface Standards

### Port Sheet
Tapping a card opens a full-height sheet with fixed regions and a fixed action bar:
- **Summary** — MAC, serial, IP, link, firmware, hostname and link id when deployed.
- **Notice** — one in-sheet panel for the current phase, failure, or confirmation. Native `alert()` and `confirm()` are not used.
- **Timeline** — the server-owned event log (`GET /api/ports/{n}/events`, WebSocket `port_event`). It survives page reloads and Chromium respawns. Verify failures show mismatch field names, never values.
- **Actions** — server-provided workflow actions only. Unqualified modes are listed with the reason (`PTP not qualified for ePMP 4518 on 5.11.1: no bench evidence`). Service actions (Netinstall) stay behind a collapsed section.
- **Action bar** — one contextual retry on failure, `Done` otherwise. Every touch target is at least 48px high with 12px gaps.
