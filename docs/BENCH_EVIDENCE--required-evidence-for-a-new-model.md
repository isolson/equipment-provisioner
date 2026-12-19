# Bench Evidence SOP

## Required evidence for a new model

Before a new model handler or model-specific template is complete, capture:

1. A successful upgrade flow. Include login, upload, status polling, reboot,
   and the first post-reboot status request.
2. A successful configuration-apply flow. Include the configuration read,
   apply request, status polling, and the post-apply read.
3. A no-configuration device backup captured before the first apply.
4. A known-good provisioned device backup captured after a successful apply.
5. Redacted request and response structure fixtures derived from the captures.

Reuse a capture only when the model, firmware, API family, and operation match.
Record that reuse in the manifest. Capture a new flow when any of those values
change or when the device rejects a request.

The no-configuration backup is a baseline. Do not replace it with a backup from
a device that already received a configuration.
