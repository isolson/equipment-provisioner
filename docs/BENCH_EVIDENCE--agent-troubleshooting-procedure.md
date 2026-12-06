# Bench Evidence SOP

## Agent troubleshooting procedure

When a device rejects an operation, an agent must:

1. Read this SOP and the relevant vendor development document.
2. Run `check_bench_evidence.py` for the exact model and firmware.
3. Read the manifest and `capture-summary.md` before opening a raw capture.
   The summary usually answers the endpoint question without the HAR.
4. Compare the captured method, endpoint, fields, body shape, status, and
   response structure with the handler.
5. Compare the live configuration with the no-configuration and known-good
   structure fixtures.
6. Record only redacted facts in the repository.
7. Add a regression test for each confirmed device behavior.
8. Run the full test gate before another bench deployment.

If required evidence is missing, stop endpoint or payload guessing. Request a
capture from the bench or perform the capture on the bench. Keep vendor
behavior in the vendor handler and keep raw evidence outside runtime code.
