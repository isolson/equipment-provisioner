# Network Provisioner Development Standards

## 3. User Interface Standards

### Theme
The kiosk uses a light, high-contrast operations-console theme for the outdoor
7-inch panel: page `#eef1f6`, white panels with `#cfd6e2` borders, dark ink
`#0f172a`, and one tone per status phase (idle `#94a3b8`, active `#0369a1`,
success `#15803d`, warning `#b45309`, error `#b91c1c`) on pale tints. Status is
never color alone; each tone pairs with an icon and a word. The
header shows the deployed git version and a live-updates dot. A stale banner
appears when no update arrived for three broadcast intervals; the page
reconnects forever with capped backoff.
