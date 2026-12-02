# Source and bench reconciliation — 2026-09-10

This page links to the detailed topics.

The development checkout was at `eee0106`, while the host reported a dirty
`4deb4c9` deployment plus scoped bench patches. Its `/opt/provisioner/.git/HEAD`
was older still (`74803bb`), so neither marker described the running files.


## Reconciled baseline

[Read this topic](RECONCILIATION_2026-09-10--reconciled-baseline.md).

## Operational boundaries

[Read this topic](RECONCILIATION_2026-09-10--operational-boundaries.md).

## Bench acceptance remains scoped


Use the dated [303L](303l-validation-2026-09-09.md),
[303X](303x-validation-2026-09-10.md), [302](302-validation-2026-09-10.md) and
[Cambium](cambium-validation-2026-09-10.md) reports for completed checks and gaps.
303X AP/management-VLAN connectivity is operator-confirmed. Correct scan masks
on 300-25/4518 are not RF validation at every width, and the 46xx 160 MHz policy
still needs a connected device. TNS-100 is excluded from new deployments.



## Validation environment

[Read this topic](RECONCILIATION_2026-09-10--validation-environment.md).

## Deployment reconciliation — 2026-09-14

[Read this topic](RECONCILIATION_2026-09-10--deployment-reconciliation-2026-09-14.md).
