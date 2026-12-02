# Ops configuration handoff for the bench provisioner

## Proposed extension (not implemented endpoints)

Extend the Ops contract with an executor job resource under
`/provisioning/executor-jobs`. Reuse its renderer and hardware resolver.

1. **Request:** POST an idempotency key, observed serial/board/architecture/
   interface inventory, RouterOS version, selected role and lifecycle state,
   and optional declared slot. Include the executor's allowlisted source SHA.
   Ops authenticates the executor and requires operator authorization for a
   slot-bound claim. Refuse an incompatible or unvalidated board before render.
2. **Poll:** GET the returned job ID. Return `pending`, `ready`, `failed`,
   `expired` or `complete`, with bounded retry guidance. Status contains no
   configuration or secrets. A retry with the same key and input returns the
   same job; different input with the same key is a conflict.
3. **Ready manifest:** bind serial, exact hardware profile and revision, role,
   state, slot/declaration revision, source SHA, supported firmware, render
   SHA-256, lint result, apply method and a versioned verification checklist.
   Reject stale identity, changed firmware, expired artifacts or unknown schema.
4. **Artifact:** deliver the complete render through an authenticated,
   short-lived, single-use mechanism. Record its digest and delivery audit.
   Keep credentials out of polling responses, URLs, logs and retained evidence.
   A lost delivery requires an explicit reissue; do not blindly replay a token.
5. **Execution and receipt:** recheck the physical unit before reset/import.
   Apply the contract's reset/upload/import sequence through the handler.
   Report each readback check plus artifact-removal verification, source and
   render digests. Ops updates current-known inventory only from verified
   results. Failed or interrupted execution never claims completion. Retain
   only the digest and contract-redacted evidence after the job.
