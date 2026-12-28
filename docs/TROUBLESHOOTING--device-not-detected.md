# Troubleshooting

## Device Not Detected

**Symptom:** Port stays on "NO LINK" or "DETECTING" and never identifies a device.

**Check the physical connection:**
```bash
# Verify VLAN interfaces exist
ip link show | grep eth0.

# Check link state on each VLAN
ip link show eth0.1991
```

If no `eth0.199x` interfaces exist, run:
```bash
sudo /opt/provisioner/scripts/setup_network.sh setup
```

**Check the switch trunk:**
```bash
# Verify trunk port carries all VLANs
# On MikroTik: /interface bridge vlan print
# Or check from the host (replace eth0 with your wired interface, e.g. enp3s0):
sudo tcpdump -i eth0 -e vlan -c 20
```

**Check device boot state:**

Devices need time to boot before they respond to HTTP probes. The port manager waits up to 120 seconds after link-up.

**Check fingerprinting:**
```bash
# Manual probe from the VLAN interface
curl --interface eth0.1991 -sk https://169.254.1.1/ -m 5
curl --interface eth0.1991 -s http://169.254.1.1/ -m 5
```

If curl returns nothing, the device may use a non-standard IP. Check `config.yaml` device IP settings.
