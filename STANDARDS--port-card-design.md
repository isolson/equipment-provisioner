# Network Provisioner Development Standards

## 3. User Interface Standards

### Port Card Design
Each port card (250px, 200px in portrait) has a left status rail and three zones:
- **Identity strip** — vendor pill in the registry color, model, port badge, link speed.
- **Status center** — 56px icon, uppercase headline, one-line detail, and a progress bar when a run or mode change is active. All of it comes from the server presentation state (`workflow_actions.presentation_for_port`), so the card can never disagree with the modal.
- **Footer strip** — mode chip (`SM VERIFIED`, `AP tw05-north`, `PTP-A`) or a hint.

Cards are built once and patched only when their state changes; no full re-render.
