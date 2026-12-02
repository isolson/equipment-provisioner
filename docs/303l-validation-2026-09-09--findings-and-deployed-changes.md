# TNA-303L-65 bench validation — 2026-09-09

## Findings and deployed changes

The original installed handler preserved the management-VLAN flags, but its
ownership table classified station profiles as mode-only. Its secrets method
handled SNMP but ignored the configured station passphrase. The host has a
station passphrase matching all four profiles in the supplied known-good
15:26:19 export.

The tested and deployed revision uses the Tachyon profile ownership, profile-secret
application, wireless readback, and supporting ownership-contract changes from
evidence revision `432274f`. It adds bounded config-read recovery and verifies
secret readback without logging values. A failed write, missing profiles, or
unavailable/mismatched readback must remain a failure.

The deployed 303L SM baseline comes from the same evidence revision. Its
schema `version` field is omitted so the deployed handler treats it as a
partial template and merges it with live config, preserving device accounts
and the device's schema version. This compensates for the existing full-export
heuristic, which otherwise mistakes the six-section reduced baseline for a
complete device export. A regression test checks that merge behavior.

The original single-read behavior failed the transient-read regression;
two failure-path tests passed. The first candidate targeted run passed 94 tests.

The first patched automatic retry exposed an additional HTTP 400: firmware
1.15 rejects newly created secured station profiles when their passphrases are
absent from the initial config POST. A controlled request with the existing host
key supplied in memory returned HTTP 200; all four profiles and their keys
matched on readback. The final handler prepares these secret-owned fields before
the initial POST, while keeping the template secret-free. The later secrets
phase still checks profile keys and SNMP readback explicitly.

Final verification: 83 focused tests passed; the full suite reported 891 passed,
4 skipped, and one pre-existing failure in
`test_mode_endpoint_requires_cambium_ptp_profile`. That Cambium expectation also
fails on the unchanged deployment. An initial subprocess-test dependency gap
was corrected in the isolated test environment. Template lint and the Python
3.9 syntax check passed. All 138 non-secret baseline expectations match the
supplied known-good 15:26:19 export.
