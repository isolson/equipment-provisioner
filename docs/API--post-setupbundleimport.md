# REST API & WebSocket Reference

## First-Run Setup

### POST /setup/bundle/import

Import a setup bundle archive into the local provisioner filesystem layout.

Accepted bundle formats:

- `.zip`
- `.tar`
- `.tar.gz`
- `.tgz`

Supported bundle contents:

- `configs/...`
- `firmware/...`
- `credentials.json`
- `manifest.yaml`
- `settings/config.yaml` or root `config.yaml`
- `settings/provisioner.env` or root `provisioner.env`

Multipart form fields:

- `file` - the archive
- `apply_system_files` - `true` to apply the bundled `config.yaml` and `provisioner.env` files to `/etc/provisioner/`

**Warning:** These files can contain credentials. Import them only on a trusted host.
