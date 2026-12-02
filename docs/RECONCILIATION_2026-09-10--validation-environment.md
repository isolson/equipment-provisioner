# Source and bench reconciliation — 2026-09-10

## Validation environment

Tests run from a separate candidate checkout under the private reconciliation
record on the host, using the existing isolated test environment (Python 3.13).
No candidate code is installed into `/opt/provisioner`. Python 3.9 compatibility
is checked by the repository syntax gate; a native Python 3.9 run remains the CI
matrix's responsibility. Documentation, template ownership and committed-evidence
gates are also required. The stale PTP test now checks the specific rejection for
an incomplete settings profile rather than expecting an obsolete generic error.

Final result: **950 tests passed, 4 skipped**; documentation, Python 3.9 syntax,
template ownership and committed-evidence gates all passed. The isolated logs
are under `/var/lib/provisioner/bench-evidence/reconciliation-2026-09-10/`.
The final live health check returned HTTP 200; provisioner and kiosk watchdog
were active, and the deployed Cambium handler hash was unchanged.
