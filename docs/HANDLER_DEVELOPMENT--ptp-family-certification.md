# Handler Development Guide

## Handler Properties (Provisioning Behavior Flags)

### PTP family certification

The vendor registry stores the certified PTP family matrix. Both endpoint
families must list the other family, and both must support the `PTP` role.
The API checks this matrix when the second device joins a link. Cambium ePMP
3K and 4K families are cross-compatible. Tachyon TNA radio families are
cross-compatible. Switch families are not PTP families.

The handler contract is also required for these vendors. `requires_ptp_settings`
prevents the generic naming-only fallback. `generate_ptp_settings()` must
validate or create the vendor radio-role settings from the protected host
profile before the handler applies the rendered configuration. Do not add RF
values to shared mode code.
