# Provisioning North Star

## Change rule

Do not make a model's captured role change the standard provisioning path.
Before changing the baseline, capture and verify a complete model-specific
SM flow. Before enabling AP or PTP, capture the role-specific apply flow,
identity fields, profile selection, and read-back result. Add a regression
test for each confirmed rule.

When a device fails, read the exact model and firmware evidence first. Check
the manifest's `config_role`. Do not reuse an AP capture as an SM baseline or
use an SM capture as an AP profile.
