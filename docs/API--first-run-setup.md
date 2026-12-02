# REST API & WebSocket Reference

## First-Run Setup

### GET /setup/readiness

Returns a first-run readiness checklist for the current bench.

This report covers:

- host config and env files
- management VLAN interface presence
- primary and custom credentials
- default config templates
- shared Cambium SM baseline
- local firmware inventory
- MikroTik provisioning switch state for the six provisioning ports, WAN uplink, and host trunk


### POST /setup/bundle/import

[Read this topic](API--post-setupbundleimport.md).

### GET /setup/bundle/export

Export the current bench state as a portable `.zip` bundle.

Query parameters:

- `include_system_files=true` to include `/etc/provisioner/config.yaml` and `/etc/provisioner/provisioner.env`

Protected runtime config assets, including Cambium field deployment exports,
are omitted from the bundle. The bundle can still contain
`credentials.json` and optional system files. Export only to a trusted host.


### GET /config-assets

List installed configuration assets. Use `device_type`, `family`, `firmware`,
`role`, `mode`, `scope`, and `config_type` as optional filters.

Protected assets return metadata only. Their content is not returned by the
list endpoint or by `GET /config-assets/content`.


### GET /config-assets/metadata

Return the registry-derived family, role, mode, scope, and asset-kind choices
for the upload form. This endpoint works on a new install with no assets.


### POST /config-assets/upload

[Read this topic](API--post-config-assetsupload.md).

### GET /config-baselines?device_type=cambium

[Read this topic](API--get-config-baselinesdevicetypecambium.md).

### POST /config-baselines/sync

Body `{"device_type": "cambium", "family": "ePMP-4K"}` (`family` optional).
Copies the tracked repo templates for that vendor (or family) into the host
config store, overwriting. This is the "Install from repo" action.


### GET /host-credentials

Per vendor: the username, which credential keys are set (`password`,
`backup_password`, `wpa_key`, `snmp_community`, `snmp_write_community`), the secrets the handler
requires, and which of those are missing. Values are never returned.
`restart_required` is true after a change until the service restarts.


### PUT /host-credentials/{device_type}

Body with any of `username`, `password`, `backup_password`, `wpa_key`,
`snmp_community`, `snmp_write_community`. Edits the host `config.yaml` in place (a dated backup is
written first, the file stays root-only). Returns the keys changed and
`restart_required`. Restart with `POST /setup/restart-service`.


### POST /setup/switch/configure

Run the MikroTik provisioning-switch setup flow non-interactively.

This is intended for a directly connected, defaulted MikroTik switch. It applies the six-port provisioning layout with a WAN uplink and a host trunk:

- `ether1-ether6` provisioning ports
- `ether7` WAN uplink
- `ether8` trunk to the host

**Request:**
```json
{
  "ip": "192.168.88.1",
  "username": "admin",
  "password": "<switch-password>",
  "skip_password_change": false
}
```


### POST /setup/templates/seed

Copy bundled repo templates from `configs/templates/` into the live data store.

**Request:**
```json
{
  "overwrite": false
}
```


### POST /setup/restart-service

Schedule a delayed `systemctl restart provisioner-web` so imported system files can take effect without shell access.
