# Provisioning North Star

## Family and role are different

The family selects compatible firmware and schema. The role selects the
upload package. The package is identified by:

```text
model → family → role → profile
```

The model-to-family mapping comes from `VendorSpec`. The model-to-role hint
comes from the handler. An ambiguous model must receive an explicit mode.
The upload API can derive the family and a known role when the model is
provided. It rejects a family that does not match the model.

This packaging helper does not change the provisioning baseline. The normal
provisioning resolver still selects the SM baseline. AP and PTP packages are
selected by the explicit post-provision mode workflow.
