# Hardware evidence handoff

## Tachyon findings to retain

- `TNA-303L-65/1.15.1-rev-8541`: the existing manifest records transition and
  reset/restore HARs, a known-good backup, and an exact post-reset backup.
  Its `transitions` list is empty, so these captures do not establish that
  automatic provisioning passed.
- `TNA-301/1.15.1-rev-55177`: the manifest records an AP process capture.
  The exact pre-first-apply baseline is missing; the supplied upload is not
  a post-apply backup or a reusable default template.
- The 303L migration record says a 1.12.4 export must not be imported directly
  onto 1.15: missing port/VAP management-VLAN flags can leave the device without
  a management address. Validate upgrade followed by a reviewed 1.15 baseline
  and a fresh device export.
- Separately, commit `1d8f5eb` fixes provisioner normalization that inserted
  inconsistent management-VLAN flags. Preserve the complete, coherent wired
  and wireless backhaul flag set. That fix is now included in this checkout.
- VLAN 12 validation must prove management DHCP and reachability over the
  intended path after apply and power cycle. A successful config POST alone
  does not prove this. Bench isolation VLANs and device management VLAN 12
  are separate networks.
- TNS-100 is legacy/end-of-life for this deployment program. Preserve historical
  evidence, but exclude it from the new-deployment validation queue.
