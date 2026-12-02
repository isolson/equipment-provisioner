# Design: Config Resolver Contract + Snapshot Schema

## 6.8 Cambium field-export profiles (family baselines)

The runtime-only shared SM profile is retired. It lived only on the host, so
git and CI could not lint it, and it carried secrets and device defaults. The
resolver now selects the model family SM baseline:

`configs/templates/cambium/ePMP-4K/5.11.1/SM/default.json` (and `ePMP-3K`)

There is no cross-family fallback. A recognized model with no family baseline
fails closed.

The `/files` upload API requires an explicit **Field deployment export** type,
family, firmware, and role. The selected role is authoritative. An export whose
radio role fields do not match the selected role is refused.

The exact export is stored in private runtime storage. The active copy is
reduced to the fields the field ownership contract lets a profile own
(`docs/PROVISIONING_NORTH_STAR.md`): fleet policy and role for SM, plus
site identity and RF for AP and PTP. Secrets, device defaults, unit identity,
and captured addresses are dropped. The upload API refuses a copy that still
breaks the contract and names the fields.

The SM policy values and the role field values trace to the known-good
fixtures under `bench-evidence/cambium/`. Full exports use native
`config_import` with `skipIllegal=1` and are imported as-is; there is no
per-model projection of device defaults.
