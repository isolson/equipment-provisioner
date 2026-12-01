"""Read named configuration fields from the device on one bench port."""

import argparse
import asyncio
import json
import logging
from pathlib import Path
from urllib.request import urlopen


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--field", action="append", required=True)
    args = parser.parse_args(argv)
    if args.port < 1:
        parser.error("port must be positive")
    return args


def interface_for_port(port: int) -> str:
    if port < 1:
        raise ValueError("port must be positive")
    return "enp3s0.%d" % (1990 + port)


def validate_fields(fields):
    forbidden = ("pass", "secret", "credential", "token", "key", "psk", "auth", "community")
    names = ("".join(char for char in field.lower() if char.isalnum()) for field in fields)
    if any(any(word in name for word in forbidden) for name in names):
        raise ValueError("credential fields cannot be requested")


def fetch_port(api_base: str, port: int):
    with urlopen("%s/api/ports" % api_base.rstrip("/"), timeout=5) as response:
        rows = json.load(response)
    for row in rows:
        if row.get("port_number") == port:
            return row
    raise RuntimeError("port is not present in the provisioner API")


async def read_fields(port: int, fields, api_base="http://192.168.10.50:8080"):
    from provisioner.config import load_config
    from provisioner.fingerprint import DeviceFingerprint, DeviceType
    from provisioner.handler_manager import HandlerManager

    validate_fields(fields)
    status = fetch_port(api_base, port)
    device_type = status.get("device_type")
    model = status.get("device_model")
    address = status.get("device_ip")
    if not device_type or not model or not address:
        raise RuntimeError("port has no complete device identity and IP")
    config = load_config("/etc/provisioner/config.yaml")
    credentials = {key: value.model_dump() for key, value in config.credentials.items()}
    alternate = {}
    alt_path = Path(config.data.local_path) / "credentials.json"
    if alt_path.exists():
        alternate = json.loads(alt_path.read_text())
    manager = HandlerManager(credentials, alternate)
    fingerprint = DeviceFingerprint(device_type=DeviceType(device_type), model=model)
    handler = manager.get_handler(fingerprint, address, interface=interface_for_port(port))
    if handler is None:
        raise RuntimeError("no handler is registered for the detected device")
    if not await handler.connect():
        raise RuntimeError("device connection failed")
    try:
        getter = getattr(handler, "get_config", None)
        if not callable(getter):
            getter = getattr(handler, "_get_config_curl", None)
        if not callable(getter):
            raise RuntimeError("handler has no read-config method")
        config_data = await getter()
        if not isinstance(config_data, dict):
            raise RuntimeError("handler returned no structured configuration")
        props = config_data.get("device_props", config_data)
        for field in fields:
            print("%s=%s" % (field, props.get(field)))
    finally:
        await handler.disconnect()


def main(argv=None):
    logging.disable(logging.CRITICAL)
    args = parse_args(argv)
    validate_fields(args.field)
    asyncio.run(read_fields(args.port, args.field))


if __name__ == "__main__":
    main()
