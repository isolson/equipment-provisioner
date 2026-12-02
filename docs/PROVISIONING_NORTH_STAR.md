# Provisioning North Star

This page links to the detailed topics.

The provisioner prepares a device for the network first. It does not guess
the device's final radio role.


## The invariant

[Read this topic](PROVISIONING_NORTH_STAR--the-invariant.md).

## Family and role are different

[Read this topic](PROVISIONING_NORTH_STAR--family-and-role-are-different.md).

## Required model settings

[Read this topic](PROVISIONING_NORTH_STAR--required-model-settings.md).

## Field ownership

[Read this topic](PROVISIONING_NORTH_STAR--field-ownership.md).

## Qualification


A post-provision mode is offered for an exact model and firmware only when a
committed bench manifest records both directions of the transition as
`success` (`sm->ap` and `ap->sm`, or `sm->ptp` and `ptp->sm`). The standard
baseline is qualified when `fresh->sm` is recorded. Unknown model or firmware
proves nothing. The kiosk shows the reason a mode is not offered.


## Change rule

[Read this topic](PROVISIONING_NORTH_STAR--change-rule.md).
