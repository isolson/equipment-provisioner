# Network Provisioner Development Standards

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

[Read this topic](STANDARDS--theme.md).

### Port Card Design

[Read this topic](STANDARDS--port-card-design.md).

### Port Sheet

[Read this topic](STANDARDS--port-sheet.md).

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
