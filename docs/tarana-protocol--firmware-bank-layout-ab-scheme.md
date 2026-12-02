# Tarana G1 gRPC-Web / gNOI Protocol Reference

## Firmware Bank Layout (A/B scheme)

| Field | gNMI Path | Example Value |
|-------|-----------|---------------|
| Bank 1 version | `/system/software/banks/state/system1` | `SYS.A3.R10.XXX.3.611.002.00` |
| Bank 2 version | `/system/software/banks/state/system2` | `SYS.A3.R10.XXX.3.622.005.00` |
| Active bank | `/system/software/state/active-bank` | `system2` |
| Current bank | `/system/software/state/current-bank` | `system2` |
| Next install | `/system/software/state/next-install-bank` | `system1` |
| Factory version | `/system/software/banks/state/factory` | `SYS.A3.R10.XXX.3.611.002.00` |

After upgrade: device runs from the newly written bank. Next install
target flips to the other bank (A/B alternation).

### Post-reboot state fields

| gNMI Path | Value |
|-----------|-------|
| `software/state/reboot/reason` | `USER_REBOOT` |
| `software/state/reboot/secondary-reason` | `USER_SW_UPGRADE` |
| `software/state/boot-status` | `success` |
| `software/state/boot-reason` | `warm boot` |
| `software/state/upgrade-status` | (empty = idle) |

---
