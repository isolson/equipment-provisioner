# Cambium ePMP Config API Reference

## Endpoints

### config_import — Upload and apply config file (JSON or TAR) — CONFIRMED

> **Confirmed via HAR capture 2026-01-28.** This is the correct endpoint for
> applying full JSON config files. Previously we incorrectly used `set_param`
> for this, which fails with `success: 0` on large key sets.

```
POST /cgi-bin/luci/;stok={stok}/admin/config_import
Content-Type: multipart/form-data
Cookie: sysauth_{ip}_{port}={session}

Fields:
  skipIllegal = 1
  image = @filename.json (type: application/json)
```

Response:

```json
{"success": 1, "filepath": "/tmp/uploaded_file", "err": ""}
```

**After upload, config is applied asynchronously.** Poll for completion:

```
POST /cgi-bin/luci/;stok={stok}/admin/get_param
Content-Type: application/x-www-form-urlencoded

act=status&applyStatusNeeded=true&debug=true
```

Poll until response contains:
```json
{"template_props": {"applyFinished": 1}}
```

During apply, the response may contain `"initiatorState": {"import": true}`
indicating the import is still in progress.

**No reboot required.** Config takes effect once `applyFinished` = 1.

**curl example:**

```bash
curl -s -k --interface eth0.104 \
  -b /tmp/cookies.txt \
  -X POST \
  -F "skipIllegal=1" \
  -F "image=@f4518-sm-defaultconfig.json;type=application/json" \
  "https://169.254.1.1/cgi-bin/luci/;stok=abc123/admin/config_import"
```

**Key details:**
- `skipIllegal=1` tells the device to skip keys it cannot set (read-only,
  tables, and hardware information) rather than rejecting the entire upload
- The `image` field name is required — this is the same field used for TAR uploads
- Works for both JSON config files and TAR backup archives
- A native full export uses the `device_props` and `template_props` wrapper
- A small partial template may use flat `device_props` keys

---

### get_param — Read device config / status — CONFIRMED

Two modes:

**Status polling (used during config apply):**
```
POST /cgi-bin/luci/;stok={stok}/admin/get_param
Content-Type: application/x-www-form-urlencoded

act=status&applyStatusNeeded=true&debug=true
```

**Full config read (used for verification):**
```
POST /cgi-bin/luci/;stok={stok}/admin/get_param
Content-Type: application/x-www-form-urlencoded

act=config_regular&debug=true
```

Response:

```json
{
  "success": "1",
  "device_props": {
    "wirelessInterfaceSSID": "my-ssid",
    "snmpSystemName": "my-hostname",
    "systemConfigDeviceName": "my-hostname",
    "cambiumCurrentuImageVersion": "5.10.4",
    ...hundreds of keys...
  },
  "template_props": { ... }
}
```

---

### set_param — Write individual config fields — CONFIRMED (small key sets only)

```
POST /cgi-bin/luci/;stok={stok}/admin/set_param
Content-Type: application/x-www-form-urlencoded
Cookie: sysauth_{ip}_{port}={session}

changed_elements=<url-encoded JSON>&debug=true
```

JSON structure:

```json
{
  "device_props": {
    "wirelessInterfaceSSID": "my-ssid",
    "snmpSystemName": "my-hostname"
  },
  "template_props": {
    "config_id": "0"
  }
}
```

Response:

```json
{"result": {}, "success": 1, "err": ""}
```

**Known behavior:**
- Works for small sets of writable keys such as SSID, hostname, and password
- Does NOT work for full config dumps (~273+ keys) — returns `success: 0, err: ""`
- No reboot required — changes take effect immediately
- Used by `apply_ap_naming()` for post-provisioning SSID/hostname changes

**Do NOT use this for full config apply. Use `config_import` instead.**

**curl example (small key set):**

```bash
curl -s -k --interface eth0.104 \
  -b /tmp/cookies.txt \
  -X POST \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "changed_elements=%7B%22device_props%22%3A%7B%22wirelessInterfaceSSID%22%3A%22test%22%7D%2C%22template_props%22%3A%7B%22config_id%22%3A%220%22%7D%7D&debug=true" \
  "https://169.254.1.1/cgi-bin/luci/;stok=abc123/admin/set_param"
```

---
