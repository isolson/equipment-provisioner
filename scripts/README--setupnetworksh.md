# Scripts

## setup_network.sh

Creates VLAN subinterfaces on the OrangePi for isolated device provisioning.

```bash
# Full setup with persistence (/etc/network/interfaces or netplan)
sudo ./scripts/setup_network.sh setup

# Quick setup (no persistence, for testing)
sudo ./scripts/setup_network.sh quick

# Show current VLAN interface status
sudo ./scripts/setup_network.sh status

# Remove all VLAN interfaces
sudo ./scripts/setup_network.sh cleanup
```

**Environment variables:**
| Variable | Default | Description |
|----------|---------|-------------|
| `PROVISIONER_INTERFACE` | `eth0` | Physical interface connected to switch trunk |
| `PROVISIONER_VLAN_START` | `1991` | First VLAN ID |
| `PROVISIONER_NUM_VLANS` | `6` | Number of provisioning VLANs |
| `PROVISIONER_LOCAL_IP` | `169.254.1.2` | IP assigned to each VLAN interface |
| `PROVISIONER_MIKROTIK_LOCAL_IP` | `192.168.88.11` | /32 source IP added to each provisioning VLAN for MikroTik default subnet reachability |

**Creates interfaces:**
- `eth0.1991` through `eth0.1996` — provisioning ports (`169.254.1.2/24` and `192.168.88.11/32` each)
- `eth0.1990` — management VLAN (192.168.88.10/24, for switch webhooks)
