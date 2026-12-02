# Troubleshooting

## VLAN Interface Binding Errors

**Symptom:** `OSError: [Errno 99] Cannot assign requested address` or connections go to wrong device.

The provisioner uses `SO_BINDTODEVICE` to bind sockets to specific VLAN interfaces. This requires:
- Running as root or with `CAP_NET_RAW` capability
- The VLAN interface must exist and be up

**Check:**
```bash
# Verify the service has the right capabilities
systemctl cat provisioner-web | grep -i cap

# Verify interfaces are up
ip addr show eth0.1991
```

**If running manually (not via systemd):**
```bash
sudo provisioner-web -c /etc/provisioner/config.yaml
```
