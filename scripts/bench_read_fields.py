"""Read named configuration fields from the device on one bench port."""

import argparse
import asyncio
import json
import logging
from pathlib import Path
import sys
from urllib.request import urlopen

ALLOWED_FIELDS = {
    "cambium": frozenset({"systemConfigDeviceName", "snmpSystemName", "firmwareVersion"}),
    "mikrotik": frozenset({"identity", "model", "board-name", "serial-number", "version"}),
    "tachyon": frozenset({"deviceName", "model", "serialNumber", "firmwareVersion"}),
}
FIELD_ERROR = "field is not allowed or has a non-scalar value"
PASSWORD_CHANGE_ERROR = "password changes are disabled in bench_read_fields"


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


def validate_fields(device_type, fields):
    allowed = ALLOWED_FIELDS.get(device_type, frozenset())
    if any(field not in allowed for field in fields):
        raise ValueError(FIELD_ERROR)


def block_password_changes(handler):
    def blocked(*args, **kwargs):
        raise RuntimeError(PASSWORD_CHANGE_ERROR)

    for method_name in dir(handler):
        normalized = method_name.lower()
        changes_password = "password" in normalized and any(
            verb in normalized for verb in ("change", "set", "apply")
        )
        if changes_password and callable(getattr(handler, method_name, None)):
            setattr(handler, method_name, blocked)


def require_scalar_fields(values, fields):
    for field in fields:
        value = values.get(field)
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError(FIELD_ERROR)
    return [(field, values.get(field)) for field in fields]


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

    status = fetch_port(api_base, port)
    device_type = status.get("device_type")
    validate_fields(device_type, fields)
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
    block_password_changes(handler)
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
            raise ValueError(FIELD_ERROR)
        props = config_data.get("device_props", config_data)
        for field, value in require_scalar_fields(props, fields):
            print("%s=%s" % (field, value))
    finally:
        await handler.disconnect()


def main(argv=None):
    logging.disable(logging.CRITICAL)
    args = parse_args(argv)
    try:
        asyncio.run(read_fields(args.port, args.field))
    except Exception:
        print("ERROR: bench field read failed", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
