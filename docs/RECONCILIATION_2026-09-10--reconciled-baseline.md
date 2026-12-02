# Source and bench reconciliation — 2026-09-10

## Reconciled baseline

Merged the preserved Git work through `5835fbc` (contract, evidence records,
kiosk/assets pages and documentation), retaining the local agent-loop commit
and the September 9–10 validation notes. Compared SHA-256 hashes of 252 selected
host source, test, documentation and asset files: 213 matched that Git revision;
39 differed or existed only on the host. Private snapshots and the original
local edits were retained before reconciliation.

The reconciliation retains the newer Git safeguards rather than replacing
source wholesale with the older dirty host tree:

- Required-secret preflight in the shared flow and setup readiness.
- Host credential editing and scoped installation of bundled baselines.
- The newer assets page and its API/tests.
- Existing evidence fixtures and their capture provenance.

It integrates the hardware-tested Tachyon profile/merge/readback/root-password
fixes, the Cambium account/SNMP-write/scan-policy fixes, their regression tests,
and the three corrected Tachyon family baselines. Standard Cambium scan masks
are selected by model in the handler; a shared 4K template no longer assigns
160 MHz to the 4518. Dated scan observations supplement historical fixtures.
The 301/302 and 303X baselines omit four device-owned or unclassified fields
that failed the template gate; their profiles and management-VLAN policy are
preserved. Archive metadata is removed from the 303X template. These template
cleanups have passed static checks; their new bytes have not been deployed.

Internal credential forwarding now uses the complete credential model in both
main setup and readiness checks. This closes the class of omission that dropped
the new SNMP write field. The credential-edit API also accepts that field and asks handlers to resolve
missing deployment credentials, including credentials with a different internal
name. API tests isolate saved bench credentials so results do not depend on
private host state.

The vendor-isolation review, epic status, contributor instructions and model
checklist now describe the actual VendorSpec architecture. The old audits
remain in Git history.
