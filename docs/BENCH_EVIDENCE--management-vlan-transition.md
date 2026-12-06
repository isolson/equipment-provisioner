# Bench Evidence SOP

## Management VLAN transition

A device management VLAN is different from the provisioner's isolation VLAN.
The default bench switch path carries each device on one isolated VLAN, such as
1991–1996. It does not automatically carry a device's internal management VLAN
12.

When a model requires a management VLAN, encode that requirement in the
sanitized model baseline and the workflow. Do not make a technician remember
the setting or enter it as an optional site value. Keep customer, tower, IP,
and credential values outside that baseline.

Before enabling a device management VLAN, confirm all of these items:

1. The switch port has the required tagged and untagged membership.
2. The bench host has a VLAN 12 interface with a valid source address.
3. The handler binds probes and API requests to that interface after the
   transition.
4. A post-apply read-back or reconnect test proves the device is reachable.

If any item is not proven, stop before the apply step. Do not mark the model
baseline as ready. Record the transition as unvalidated process evidence.

For a Tachyon radio, capture the complete management-tag set. Include the
wired port and the station backhaul. Do not infer one field from another. The
handler must preserve the coherent set from the sanitized baseline or a
verified export.
