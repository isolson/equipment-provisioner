# Host Setup

This page links to detailed topics.

The provisioner runs on a Linux host that drives a MikroTik switch and (optionally) a touchscreen kiosk UI. This doc covers the recommended hardware, SSH access, and deployment workflow.

The installer creates `/var/lib/provisioner/bench-evidence` with mode `700`.
Store raw hardware captures there. See [Bench Evidence SOP](BENCH_EVIDENCE.md)
for the required files and access procedure.


## Recommended hardware: Lenovo ThinkPad Yoga 11e

[Read this topic](HOST_SETUP--recommended-hardware-lenovo-thinkpad-yoga-11e.md).

## SSH access

[Read this topic](HOST_SETUP--ssh-access.md).

### 1Password SSH agent

[Read this topic](HOST_SETUP--ssh-access.md).

## Deploying code

[Read this topic](HOST_SETUP--deploying-code.md).

### Copying config templates (operator only)

[Read this topic](HOST_SETUP--deploying-code.md).

## Config files: `/etc` vs `/opt`

[Read this topic](HOST_SETUP--config-files-etc-vs-opt.md).

### Secrets: `/etc/provisioner/provisioner.env`

[Read this topic](HOST_SETUP--config-files-etc-vs-opt.md).

Verified business router and switch mode jobs send an operator-supplied factory label login to Ops. Set `FACTORY_LOGIN_OPS_URL` to the Ops API base URL and `FACTORY_LOGIN_PROVISIONER_API_KEY` to the provisioner-only factory-login key in this file. The job reports `intake not configured` and stays incomplete when the key is missing.

## systemd capabilities

[Read this topic](HOST_SETUP--systemd-capabilities.md).

## Related

- [docs/KIOSK_ARCHITECTURE.md](KIOSK_ARCHITECTURE.md) — how the kiosk session is constructed (startx, openbox, auto-rotate, display sleep/wake)
- [docs/mikrotik-netinstall.md](mikrotik-netinstall.md) — why x86 is required for Netinstall
