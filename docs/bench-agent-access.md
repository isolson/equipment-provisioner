# Bench access for agents

An agent can inspect provisioner state and run reversible bench commands after the operator asks it to work on the bench. The agent must not handle physical devices or type device passwords.

## Access and limits

The bench host is `192.168.10.50`. The approved interactive access path is from `llm01` as `serveradmin`, using `~/.ssh/id_conductor`; `sudo -n` on the bench host needs no password. Use SSH only when the operator asks in that session. Loop and worker agents do not access live hardware. Do not read, print, or copy credentials. Run provisioner Python commands with the service environment:

```sh
sudo -n systemd-run --quiet --pipe --wait \
  -p EnvironmentFile=-/etc/provisioner/provisioner.env \
  -p WorkingDirectory=/opt/provisioner \
  -E PYTHONPATH=/opt/provisioner \
  /opt/provisioner/venv/bin/python scripts/COMMAND.py ARGS
```

The access path needs hardening. Issue [sixtyops/treehouse-architecture#4249](https://github.com/sixtyops/treehouse-architecture/issues/4249) records that agent-reachable credentials can reach real Semaphore runs and router logins. Router logins and physical work remain human-only until that access is removed.

## Agent actions and read-backs

Read port state and its event history:

```sh
curl -fsS http://192.168.10.50:8080/api/ports
curl -fsS http://192.168.10.50:8080/api/ports/PORT/events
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

Only an interactive agent that the operator asked in that session may disable or enable a provisioning port. Loop and worker agents must not edit `/etc/provisioner/config.yaml` or restart the service. Back up the config before editing `ports.disabled`, then restart the web service and read back the config, service state, and port API:

```sh
sudo cp -a /etc/provisioner/config.yaml /etc/provisioner/config.yaml.bak
sudoedit /etc/provisioner/config.yaml
sudo systemctl restart provisioner-web
sudo grep -A8 '^ports:' /etc/provisioner/config.yaml
sudo systemctl is-active provisioner-web
curl -fsS http://192.168.10.50:8080/api/ports
```

Deploy and rollback are operator work. Run a deploy only after Isaac gives an explicit go for that exact deploy. After that go, an interactive agent such as the coordinator may run `./scripts/deploy.sh --allow-branch` or `./scripts/deploy.sh --rollback`. Loop and worker agents never run these commands. The `AGENTS.md` rule is: “Do not run scripts/deploy.sh. Deploys and real-hardware tests are operator work.”

After the deploy or rollback, read back the deployed revision, service state, and health:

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

## Isaac only

Isaac plugs in units and cables, holds reset buttons, and types a sticker password on the kiosk. The `AGENTS.md` rule is: “Loop agents do not run SSH commands. An interactive agent may SSH to the provisioner host only when the operator asks for it in that session. Read the current state first, and read it back after each change.” The worker rules are: “Do not change `/etc/provisioner/config.yaml` or systemd units.” “Do not access live provisioning hardware or call live device APIs.”

After every action, read back the affected state before continuing. Stop if the read-back differs from the requested result.
