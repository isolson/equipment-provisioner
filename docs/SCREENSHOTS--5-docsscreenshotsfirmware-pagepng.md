# Screenshot Guide for README

## Required Screenshots

### 5. `docs/screenshots/firmware-page.png`

**Location in README:** "Firmware Management" section

**What to capture:**
- `/firmware` page showing:
  - List of available firmware versions per vendor
  - At least one cached firmware file (green checkmark or "Cached" badge)
  - One firmware file downloading (progress bar if available)
  - File sizes and dates
- Include the page header with the "Manage Assets" and "Console Settings" links.

**How to capture:**
1. Navigate to `http://192.168.88.10:8080/firmware`
2. If no downloads in progress, manually trigger one via API:
   ```bash
   curl -X POST http://192.168.88.10:8080/api/firmware/download \
     -H "Content-Type: application/json" \
     -d '{"vendor": "cambium", "model": "force_300_25"}'
   ```
3. Screenshot the full page

---
