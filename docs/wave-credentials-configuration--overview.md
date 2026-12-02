# Ubiquiti Wave Device Configuration

## Overview

Wave devices use a REST API at `/api/v1.0/system/airos/configuration` for configuration management. This is different from traditional airOS devices which use SSH and text-based `system.cfg` files.

The Wave Nano process capture is indexed in
[`bench-evidence/ubiquiti/Wave-Nano/unknown/`](../bench-evidence/ubiquiti/Wave-Nano/unknown/).
It confirms the configuration endpoint and body shape. It does not confirm a
management-VLAN transition. Wave Nano requires management VLAN 12 in the
standard deployment. Do not make a technician remember this setting. After the
bench switch, host VLAN interface, and reconnect path pass a hardware test,
include `network.interfaces.data.mgmtVLAN: 12` in the sanitized Wave Nano
baseline and make the workflow check it. A device that receives `mgmtVLAN: 12`
can stop answering the untagged provisioning VLAN.
