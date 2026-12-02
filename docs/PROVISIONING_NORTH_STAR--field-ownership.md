# Provisioning North Star

## Field ownership

Every configuration field has exactly one owner. A field never belongs to two
groups. A field that no contract names is a device default.

| Owner | Rule |
| --- | --- |
| `fleet_policy` | The SM baseline writes it. Read-back verifies the exact value. |
| `role` | The SM baseline writes it. Read-back verifies the exact value. These fields define the radio role. |
| `secret` | Only the handler secret path writes it, from the host credentials. Never in a template. Never logged. Presence only. |
| `device_default` | Never written. Optionally verified unchanged against the no-config fixture. |
| `mode_action` | Never in the SM baseline. Only the explicit AP or PTP workflow writes it. |

Each handler declares one table (`FIELD_OWNERSHIP`). The shared module
`provisioner/field_ownership.py` lints templates, derives verification, and
contains no vendor name. `scripts/check_templates.py` fails CI on a template
that carries a secret, a device default, a site identity, or an unclassified
field, or that lacks a required role field.

Every value in a template or a handler table must trace to a redacted
known-good fixture under `bench-evidence/` (`values` map). A test compares
them. A value change starts with a new fixture, not a discussion.
