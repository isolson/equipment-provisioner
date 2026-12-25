# Bench access for agents

An agent can inspect provisioner state and run reversible bench commands after the operator asks it to work on the bench. The agent must not handle physical devices or type device passwords.

## Access and limits

Use the approved interactive SSH path to `<bench-host>` as the configured `<bench-user>` with the bench SSH key (`<ssh-key>`) only when the operator asks in that session. Loop and worker agents do not access live hardware. Do not read, print, or copy credentials. Run provisioner Python commands with the service environment:

```sh
sudo -n systemd-run --quiet --pipe --wait \
  -p EnvironmentFile=-/etc/provisioner/provisioner.env \
  -p WorkingDirectory=/opt/provisioner \
  -E PYTHONPATH=/opt/provisioner \
  /opt/provisioner/venv/bin/python scripts/COMMAND.py ARGS
```

Router logins, fleet credential administration, and physical work remain operator-only per `AGENTS.md`.

## Agent actions and read-backs

Read port state and its event history:

```sh
curl -fsS http://<bench-host>:8080/api/ports
curl -fsS http://<bench-host>:8080/api/ports/PORT/events
```

Read the response and confirm the requested port, device identity, result, and event sequence. Do not paste unrelated status data into reports.

Read named device fields through the provisioner's handler and the port VLAN interface:

```sh
sudo -n systemd-run --quiet --pipe --wait \
  -p EnvironmentFile=-/etc/provisioner/provisioner.env \
  -p WorkingDirectory=/opt/provisioner -E PYTHONPATH=/opt/provisioner \
  /opt/provisioner/venv/bin/python scripts/bench_read_fields.py \
  --port PORT --field systemConfigDeviceName
```

Add one `--field NAME` for each approved field. The helper binds to `enp3s0.<1990+PORT>`. Read back only the printed field names and values. Never request or print a credential, key, token, or PSK.

Only an interactive agent that the operator asked in that session may cycle switch PoE. Loop and worker agents must not do this. The helper maps the provisioner port through `/api/switch/port-mapping`, reads `poe-out`, turns it off, waits, restores the original value, and prints each read-back. Check the plan first:

```sh
sudo -n systemd-run --quiet --pipe --wait \
  -p EnvironmentFile=-/etc/provisioner/provisioner.env \
  -p WorkingDirectory=/opt/provisioner -E PYTHONPATH=/opt/provisioner \
  /opt/provisioner/venv/bin/python scripts/bench_poe_cycle.py \
  --port PORT --seconds 10 --dry-run
```

Then run the same command without `--dry-run`. Read back `BEFORE`, `OFF`, and `RESTORED`; confirm the restored value matches `BEFORE`.

Agents do not disable or enable a provisioning port. That change edits `/etc/provisioner/config.yaml` and restarts `provisioner-web`, and `AGENTS.md` makes both operator work. Ask the operator to make the change. After the operator reports it, read back the port state:

```sh
curl -fsS http://<bench-host>:8080/api/ports
```

Agents do not run a deploy or a rollback. The `AGENTS.md` rule is: “Do not run scripts/deploy.sh. Deploys and real-hardware tests are operator work.” The operator follows [the live testing SOP](live-testing-sop.md). After the operator reports a deploy or rollback, read back the deployed revision, service state, and health:

```sh
cat /opt/provisioner/.deployed-rev
systemctl is-active provisioner-web
curl -fsS http://127.0.0.1:8080/health
```

Read the service journal without exposing environment values:

```sh
journalctl -u provisioner-web --no-pager
```

Check the timestamp, service state, and relevant error or completion lines. Do not copy credential-bearing output.

## Operator only

The operator plugs in units and cables, holds reset buttons, and types a sticker password on the kiosk. The operator edits `/etc/provisioner/config.yaml`, restarts `provisioner-web`, and runs each deploy and rollback. The `AGENTS.md` rule is: “Loop runs never SSH. An interactive collaborator may SSH to the provisioner host only when the operator asks in that session; read current state before and after each change.” The worker rules are: “Do not change `/etc/provisioner/config.yaml` or systemd units.” “Do not access live provisioning hardware or call live device APIs.”

After every action, read back the affected state before continuing. Stop if the read-back differs from the requested result.
