# Handler Development Guide

## Handler Properties (Provisioning Behavior Flags)

### Property Combinations by Vendor

| Handler | dual_bank | update_triggers_reboot | verify_active_bank | fw2_skips_reboot | config_after_all_firmware | password_change |
|---------|-----------|----------------------|-------------------|-----------------|-------------------------|----------------|
| Cambium | Yes | No | No | No | No | Yes |
| MikroTik | No | No | No | No | No | No |
| Tachyon (APs) | Yes | Yes | Yes | No | No | Yes |
| Tachyon (TNS switches, future scope) | Yes | Yes | Yes | No | **Yes** | Yes |
| Tarana | Yes | No | Yes | **Yes** | No | No |
| Ubiquiti (Wave) | Yes | No | No | No | No | Yes |
| Ubiquiti (AirOS) | No | No | No | No | No | No |

Wave Nano has a required model setting: management VLAN 12. Do not make this
an optional operator field. After the bench path is verified, carry the value
in the sanitized model baseline and expose a handler-owned readiness check.
