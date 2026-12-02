"""Cycle PoE on one mapped provisioning port and restore its prior setting."""

import argparse
import json
import logging
import sys
import time
from typing import Dict
from urllib.request import urlopen


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.port < 1 or args.seconds < 0:
        parser.error("port must be positive and seconds must not be negative")
    return args


def switch_name_for_port(mapping: Dict[str, int], port: int) -> str:
    matches = [name for name, number in mapping.items() if number == port]
    if len(matches) != 1:
        raise ValueError("switch mapping has no unique entry for port %d" % port)
    return matches[0]


def fetch_mapping(api_base: str) -> Dict[str, int]:
    with urlopen(api_base.rstrip("/") + "/api/switch/port-mapping", timeout=5) as response:
        return json.load(response).get("ports", {})


def run_cycle(port: int, seconds: float, dry_run: bool, sleep=time.sleep) -> None:
    from librouteros import connect
    from provisioner.config import load_config, switch_management_credentials

    config = load_config("/etc/provisioner/config.yaml")
    management = config.network.management
    host = management.switch_ip or getattr(management, "gateway", None)
    if not host:
        raise RuntimeError("switch management address is not configured")
    username, password = switch_management_credentials(config)
    mapping = fetch_mapping("http://192.168.10.50:8080")
    name = switch_name_for_port(mapping, port)
    if dry_run:
        print("DRY RUN port=%d switch_port=%s duration=%s" % (port, name, seconds))
        return
    client = connect(host=host, username=username, password=password, timeout=5.0)
    poe = client.path("/interface/ethernet/poe")
    rows = [row for row in poe.select() if row.get("name") == name]
    if len(rows) != 1:
        raise RuntimeError("no unique PoE row for mapped switch port")
    row = rows[0]
    original = row.get("poe-out")
    print("BEFORE port=%d poe-out=%s" % (port, original))
    try:
        poe.update(**{".id": row[".id"], "poe-out": "off"})
        state = [item.get("poe-out") for item in poe.select() if item.get("name") == name]
        print("OFF readback=%s" % state)
        sleep(seconds)
    finally:
        poe.update(**{".id": row[".id"], "poe-out": original})
        state = [item.get("poe-out") for item in poe.select() if item.get("name") == name]
        print("RESTORED readback=%s" % state)


def main(argv=None):
    logging.disable(logging.CRITICAL)
    args = parse_args(argv)
    try:
        run_cycle(args.port, args.seconds, args.dry_run)
    except Exception:
        print("ERROR: bench PoE cycle failed", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
