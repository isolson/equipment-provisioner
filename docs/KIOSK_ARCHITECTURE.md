# Kiosk Architecture

This page links to the detailed topics.

When the provisioner image is built with `--kiosk` (see `image/chroot-install.sh`), the host boots into a full-screen Chromium pointing at the provisioner UI. This doc explains the moving parts.


## Boot chain

[Read this topic](KIOSK_ARCHITECTURE--boot-chain.md).

### Same-uid X access

[Read this topic](KIOSK_ARCHITECTURE--boot-chain.md).

## Companion services

[Read this topic](KIOSK_ARCHITECTURE--companion-services.md).

## Display sleep/wake

[Read this topic](KIOSK_ARCHITECTURE--display-sleepwake.md).

### Wake on device connect

[Read this topic](KIOSK_ARCHITECTURE--display-sleepwake.md).

## Auto-rotate

[Read this topic](KIOSK_ARCHITECTURE--auto-rotate.md).

### Manual smoke tests

[Read this topic](KIOSK_ARCHITECTURE--auto-rotate.md).

## Related


- [HOST_SETUP.md](HOST_SETUP.md) — Recommended hardware, SSH access, systemd capabilities
- `image/chroot-install.sh` — Canonical install steps (run during image build)
- `image/auto-rotate.py`, `image/auto-rotate.service` — Auto-rotate source
- `provisioner/display.py` — DisplayController source
