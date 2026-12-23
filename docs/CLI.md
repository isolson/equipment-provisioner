# CLI Reference

Installing the package (`pip install -e ".[dev,web,snmp]"`) exposes three console entrypoints defined in `pyproject.toml`:

- `provisioner-web` — Web dashboard, REST/WebSocket API, and full provisioner loop (used by `systemd/provisioner-web.service`).
- `provisioner` — Headless provisioner daemon with no web server (used by `systemd/provisioner.service`).
- `provisioner-cli` — Manual diagnostic, backup, firmware, config, reboot, and mock-test utility.

Do not run `provisioner.service` alongside `provisioner-web.service` on the same host; see [Companion services](KIOSK_ARCHITECTURE--companion-services.md).

## `provisioner-web`

Entrypoint: `provisioner.web_server:main`

```bash
provisioner-web [-c CONFIG] [--host HOST] [-p PORT] [--standalone] [--log-level LEVEL]
```

| Option | Default | Description |
| --- | --- | --- |
| `-c`, `--config` | `config.yaml` | Path to runtime YAML configuration file (for example `/etc/provisioner/config.yaml`). |
| `--host` | `0.0.0.0` | Address to bind the HTTP/WebSocket server. |
| `-p`, `--port` | `8080` | TCP port to bind. |
| `--standalone` | `false` | Run the web interface only, without starting the hardware provisioner loop. |
| `--log-level` | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

## `provisioner`

Entrypoint: `provisioner.main:main`

```bash
provisioner [-c CONFIG] [--version]
```

| Option | Default | Description |
| --- | --- | --- |
| `-c`, `--config` | `config.yaml` | Path to runtime YAML configuration file. |
| `--version` | — | Print package version and exit. |

## `provisioner-cli`

Entrypoint: `provisioner.cli:main`

Global option: `-v` / `--verbose` enables debug logging.

Security note: do not pass production passwords in shell commands or history. Use the host environment or approved bench credential flow.

| Subcommand | Key Arguments | Purpose |
| --- | --- | --- |
| `scan` | `--subnet`, `--interface` | Scan a subnet for devices on the selected interface. |
| `identify` | `ip`, `--timeout` | Fingerprint device vendor and model at `ip`. |
| `info` | `ip`, `--type`, `--username` | Read device model, serial, firmware, and bank info. |
| `backup` | `ip`, `--type`, `--output` | Export current device configuration to a local file. |
| `config` | `ip`, `--type`, `--file`, `--show-current`, `--yes` | Apply a JSON configuration file to a device. |
| `firmware` | `ip`, `--type`, `--file`, `--update`, `--reboot`, `--bank`, `--timeout`, `--yes` | Upload firmware and optionally trigger update and reboot. |
| `provision` | `ip`, `--type`, `--config`, `--firmware`, `--dual-bank` | Run full manual provisioning against one device. |
| `reboot` | `ip`, `--type`, `--wait`, `--timeout`, `--yes` | Reboot a device and optionally wait for return. |
| `reboot-verify` | `ip`, `--type`, `--username`, `--timeout`, `--dry-run` | Run self-heal reboot and read-back verification (see [Self-Heal Reboot Lab Proof](SELF_HEAL_REBOOT_LAB_PROOF.md)). |
| `test` | `--device-type`, `--firmware`, `--failures` | Run an offline provisioning simulation against `MockHandler` (no hardware required). |

Supported `--type` choices derive from `provisionable_device_types()` in `provisioner/vendor_registry.py` (`cambium`, `mikrotik`, `tachyon`, `tarana`, `ubiquiti`).

Run `provisioner-cli <subcommand> --help` for full option details.
