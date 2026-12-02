# Bench Evidence SOP

## Capture procedure

1. Reset the unit to the required baseline.
2. Start the browser network recorder before login.
3. Perform one complete operation without unrelated browser actions.
4. Export the HAR before closing the recorder.
5. Export the device backup before and after the operation.
6. Copy the raw files to the matching secure evidence directory.
7. Set directory mode to `700` and file mode to `600`.
8. Run `scripts/summarize_har.py` on the capture. Add `--note` lines that say
   what the capture did and what it proves. Commit the summary in the record
   and copy it beside the raw HAR on the host.
9. Add the manifest and redacted structure fixtures to the repository.
10. Record confirmed facts in the vendor development document and cite the
    capture by record path.

When packaging a structured upload, provide the detected model to the asset
upload path. The registry derives the family and the handler derives a known
model default role. Supply an explicit role or mode for models that support
multiple roles, and supply the AP direction/profile when required. A family
name that disagrees with the model is rejected.

Do not upload the raw capture as the canonical package. Create a separate
sanitized asset with only reusable model, family, role, and profile values.
Keep customer and tower identity in the job-specific mode-rendering path.

Do not paste raw HAR or backup content into chat, issues, or pull requests.
Do not place raw files in the repository checkout. Use the secure evidence
directory on the bench host.
