# Network Provisioner Development Standards

This page links to the detailed topics.

This document defines the technical standards and constraints that MUST be followed when developing or modifying this codebase. Review this document before making changes.


## 1. Network Interface Handling

[Read this topic](STANDARDS--1-network-interface-handling.md).

### VLAN Isolation

[Read this topic](STANDARDS--1-network-interface-handling.md).

## 2. Multi-Vendor Device Support

[Read this topic](STANDARDS--2-multi-vendor-device-support.md).

### Handler Architecture

[Read this topic](STANDARDS--2-multi-vendor-device-support.md).

## 3. User Interface Standards


### Target Hardware
- Primary display: 7" touchscreen (800x480 or 1024x600)
- Touch input only - no keyboard/mouse assumed
- Outdoor/bright light viewing conditions


### Touch Target Sizing
- Minimum touch target: 44x44 CSS pixels (per Apple HIG)
- Recommended button size: 48x48 pixels or larger
- Spacing between touch targets: minimum 8px


### Button Styling
```css
/* Standard button */
.btn {
    min-height: 48px;
    min-width: 48px;
    padding: 12px 24px;
    font-size: 16px;
    border-radius: 8px;
}

/* Large action button */
.btn-lg {
    min-height: 64px;
    padding: 16px 32px;
    font-size: 18px;
}
```


### Layout Guidelines
- Use large, clear status indicators
- Prefer single-column layouts for main content
- Keep navigation simple - avoid deep hierarchies
- Use high contrast colors for readability
- Progress indicators must be clearly visible


### Theme

The kiosk uses a light, high-contrast operations-console theme for the outdoor
7-inch panel: page `#eef1f6`, white panels with `#cfd6e2` borders, dark ink
`#0f172a`, and one tone per status phase (idle `#94a3b8`, active `#0369a1`,
success `#15803d`, warning `#b45309`, error `#b91c1c`) on pale tints. Status is
never color alone; each tone pairs with an icon and a word. The
header shows the deployed git version and a live-updates dot. A stale banner
appears when no update arrived for three broadcast intervals; the page
reconnects forever with capped backoff.

### Port Card Design

Each port card (250px, 200px in portrait) has a left status rail and three zones:
- **Identity strip** — vendor pill in the registry color, model, port badge, link speed.
- **Status center** — 56px icon, uppercase headline, one-line detail, and a progress bar when a run or mode change is active. All of it comes from the server presentation state (`workflow_actions.presentation_for_port`), so the card can never disagree with the modal.
- **Footer strip** — mode chip (`SM VERIFIED`, `AP tw05-north`, `PTP-A`) or a hint.

Cards are built once and patched only when their state changes; no full re-render.

### Port Sheet

Tapping a card opens a full-height sheet with fixed regions and a fixed action bar:
- **Summary** — MAC, serial, IP, link, firmware, hostname and link id when deployed.
- **Notice** — one in-sheet panel for the current phase, failure, or confirmation. Native `alert()` and `confirm()` are not used.
- **Timeline** — the server-owned event log (`GET /api/ports/{n}/events`, WebSocket `port_event`). It survives page reloads and Chromium respawns. Verify failures show mismatch field names, never values.
- **Actions** — server-provided workflow actions only. Unqualified modes are listed with the reason (`PTP not qualified for ePMP 4518 on 5.11.1: no bench evidence`). Service actions (Netinstall) stay behind a collapsed section.
- **Action bar** — one contextual retry on failure, `Done` otherwise. Every touch target is at least 48px high with 12px gaps.

### Mode Change Flow
One flow for AP, PTP, and Restore SM: parameters, live preview from
`POST /api/ports/{n}/mode-preview` (current and target mode, the identity
fields that change, PTP side and peer, profile), an explicit confirm screen,
then progress from the mode job and the timeline. The preview never reserves
a PTP side; the apply reserves it once.


### Responsive Behavior
- UI must work at 800x480 minimum
- Test all views at target resolution before deployment
- Scrolling should be smooth and predictable

## 4. Security Requirements

[Read this topic](STANDARDS--4-security-requirements.md).

### Credential Storage

[Read this topic](STANDARDS--4-security-requirements.md).

## 5. Code Organization

[Read this topic](STANDARDS--5-code-organization.md).

### Directory Structure

[Read this topic](STANDARDS--5-code-organization.md).

## 6. Testing Requirements

[Read this topic](STANDARDS--6-testing-requirements.md).

### Before Deployment

[Read this topic](STANDARDS--6-testing-requirements.md).

## 7. Cambium ePMP Handler Rules

[Read this topic](STANDARDS--7-cambium-epmp-handler-rules.md).

### Do NOT Guess Cambium Endpoints

[Read this topic](STANDARDS--7-cambium-epmp-handler-rules.md).

## 8. Common Pitfalls (All Vendors)

[Read this topic](STANDARDS--8-common-pitfalls-all-vendors.md).

### Avoid These Mistakes

[Read this topic](STANDARDS--8-common-pitfalls-all-vendors.md).
