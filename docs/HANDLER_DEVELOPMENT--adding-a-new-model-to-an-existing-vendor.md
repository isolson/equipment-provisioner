# Handler Development Guide

## Adding a New Vendor

### Adding a New Model to an Existing Vendor

1. Read the exact model/firmware evidence and identify its role and capabilities.
2. Add firmware patterns and model patterns to the existing vendor's `VendorSpec`
   and `ConfigFamilySpec`. Reuse a family only when its schema and role agree.
3. Put the reviewed template in the registered family/firmware/role path. Test
   `ConfigStore.get_config_template()` for the actual API-reported model name;
   creating an arbitrary model directory does not register it.
4. Put model differences in handler properties or handler-owned preparation.
   Example: 4518 and 46xx share ePMP-4K templates but need scan masks 19 and 51.
   Do not add model branches to the shared engine or assume all siblings have
   the same capability. Preserve legacy aliases only where still required.
5. Test the new model and an existing sibling, including template selection,
   firmware lookup, missing credentials and failed readback. Run the full suite
   and static/evidence gates before promotion.
6. Validate the exact model on hardware. Record factory-reset provisioning,
   fresh standard login and default-login rejection, AP/link connectivity,
   management VLAN DHCP/reachability, traffic and cold-power persistence as
   separate checks. A family match does not qualify a new model.

TNS-100 is end-of-life for this deployment program. Keep historical support and
records, but exclude it from new-deployment qualification.
