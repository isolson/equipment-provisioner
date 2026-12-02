# Provisioning North Star

## The invariant

Every supported radio follows this order:

1. Detect and identify the model.
2. Apply the verified standard SM baseline.
3. Apply firmware and verify the device.
4. Elevate the device to AP or PTP only when an operator requests it.

The SM baseline is the safe starting state. AP is an explicit deployment
choice. AP setup requires its own approved profile, such as a tower direction.
PTP setup requires its own link and side selection.

An AP process capture is not an AP default for every model in its firmware
family. For example, the TNA-301 bench capture is AP process evidence. It is
not a canonical template because it contains tower/customer identity. TNA-302
shares the TNA-301-302 family but normally uses an SM upload. TNA-303X can use
either role and requires an explicit choice. TNA-305X, TNA-305A, and TNS-100
are not in the current Tachyon scope.
