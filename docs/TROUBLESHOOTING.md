# Troubleshooting

This page links to the detailed topics.

Common issues and how to debug them.

For device API, firmware, configuration, and verification faults, first follow
the [Bench Evidence SOP](BENCH_EVIDENCE.md). Read the exact model and firmware
manifest before you change handler code.


## Hardware API or Configuration Failure

[Read this topic](TROUBLESHOOTING--hardware-api-or-configuration-failure.md).

## Device Not Detected

[Read this topic](TROUBLESHOOTING--device-not-detected.md).

## Login Fails / "NEEDS CREDENTIALS"

[Read this topic](TROUBLESHOOTING--login-fails-needs-credentials.md).

## Login failed: reset may resolve

[Read this topic](TROUBLESHOOTING--login-failed-reset-may-resolve.md).

## Provisioning Stuck / Never Completes

[Read this topic](TROUBLESHOOTING--provisioning-stuck-never-completes.md).

## VLAN Interface Binding Errors

[Read this topic](TROUBLESHOOTING--vlan-interface-binding-errors.md).

## Web UI Not Loading


**Check the service:**
```bash
sudo systemctl status provisioner-web
journalctl -u provisioner-web --no-pager -n 50
```

**Check the port:**
```bash
ss -tlnp | grep 8080
```

If another process is using port 8080, start `provisioner-web` with `--port 8081` (or update the `--port` argument in `systemd/provisioner-web.service`).

**Kiosk mode not starting:**
```bash
# Check the kiosk watchdog
systemctl status kiosk-watchdog

# Check the X11 and Chromium processes
ps -ef | grep '[X]org'
ps -ef | grep '[c]hromium'
```


## GPIO LEDs Not Working


**Symptom:** No LED or buzzer activity on provisioning events.

GPIO only works on OrangePi hardware. On other SBCs:
- Check that `OPi.GPIO` is installed: `pip show OPi.GPIO`
- Verify pin numbering in `config.yaml` matches your board's BOARD numbering scheme
- Check that the GPIO group permissions allow access

**Disable GPIO (if not using OrangePi):**
Set `gpio.enabled: false` in `config.yaml`.


## Database Errors


**Symptom:** Job history not saving or API returns empty jobs.

```bash
# Check database file
ls -la /var/lib/provisioner/history.db

# Check permissions
stat /var/lib/provisioner/history.db
```

The database is SQLite. Deleting it removes the job history. Make a backup before
you continue. Stop the service before you remove the file.

**Warning:** The following commands permanently remove the local job history.

```bash
sudo systemctl stop provisioner-web
sudo cp /var/lib/provisioner/history.db /var/lib/provisioner/history.db.backup
sudo rm -- /var/lib/provisioner/history.db
sudo systemctl start provisioner-web
```


## Notifications Not Sending


**Check webhook URLs:**
```bash
# Test Slack webhook directly
curl -X POST -H 'Content-type: application/json' \
  --data '{"text":"test"}' \
  "$SLACK_WEBHOOK_URL"
```

**Check that the host has internet access** (notifications require outbound HTTPS). Provisioning devices locally does not need internet, but webhooks do.

Webhooks are configured in `/etc/provisioner/config.yaml` or via environment variables in `/etc/provisioner/provisioner.env`.


## Viewing Logs


```bash
# Live logs
journalctl -u provisioner-web -f

# Last 100 lines
journalctl -u provisioner-web --no-pager -n 100

# Filter by severity
journalctl -u provisioner-web -p err

# Log file (if configured)
tail -f /var/log/provisioner.log
```

Set log level in `config.yaml`:
```yaml
logging:
  level: DEBUG  # DEBUG, INFO, WARNING, ERROR
```
