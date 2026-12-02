# Troubleshooting

## Hardware API or Configuration Failure

**Symptom:** The device rejects an upgrade or configuration request, or
read-back verification reports a mismatch.

Read the model and firmware evidence before you change code. Compare the
captured method, endpoint, fields, body shape, response status, and live
configuration structure with the handler.

Keep raw HAR files and device backups in the secure evidence root. Do not put
them in git or chat. Add only redacted endpoint facts to the vendor document.

Add a regression test for each confirmed device behavior. Run the full test
gate before you deploy to the bench.
