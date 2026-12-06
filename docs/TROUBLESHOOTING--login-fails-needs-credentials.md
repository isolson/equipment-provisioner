# Troubleshooting

## Login Fails / "NEEDS CREDENTIALS"

**Symptom:** Device detected but provisioning stops at login.

The provisioner tries credentials in this order:
1. The configured factory credentials for the device type
2. Custom credentials set via the UI settings page
3. Falls back to prompting the user via the UI

**Fix:**
- Tap the port card and enter the correct credentials
- Or set credentials in the UI settings page (gear icon) to apply fleet-wide
- For devices with changed passwords, add a custom credential with `POST /api/default-credentials/{device_type}`.

**Check logs for the specific error:**
```bash
journalctl -u provisioner-web -f | grep -i "login\|auth\|credential"
```
