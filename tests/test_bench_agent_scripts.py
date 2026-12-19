import pytest

from scripts.bench_poe_cycle import parse_args as parse_poe_args, switch_name_for_port
from scripts.bench_read_fields import (
    block_password_changes,
    interface_for_port,
    parse_args as parse_fields_args,
    require_scalar_fields,
    validate_fields,
)


def test_poe_arguments():
    args = parse_poe_args(["--port", "2", "--seconds", "4", "--dry-run"])
    assert (args.port, args.seconds, args.dry_run) == (2, 4, True)


def test_poe_rejects_non_positive_port():
    with pytest.raises(SystemExit):
        parse_poe_args(["--port", "0"])


def test_switch_mapping_resolves_port_from_api_shape():
    assert switch_name_for_port({"ether2": 2, "ether3": 3}, 2) == "ether2"


def test_switch_mapping_requires_unique_port():
    with pytest.raises(ValueError):
        switch_name_for_port({"ether2": 2, "ether3": 2}, 2)


def test_read_fields_arguments_and_interface_mapping():
    args = parse_fields_args(["--port", "2", "--field", "device_name", "--field", "serial"])
    assert args.field == ["device_name", "serial"]
    assert interface_for_port(args.port) == "enp3s0.1992"


def test_interface_rejects_non_positive_port():
    with pytest.raises(ValueError):
        interface_for_port(0)


def test_read_fields_reject_credential_names():
    with pytest.raises(ValueError):
        validate_fields("cambium", ["systemPassword"])


def test_read_fields_allowlist_accepts_cambium_identity_fields():
    validate_fields("cambium", ["systemConfigDeviceName", "snmpSystemName"])


def test_read_fields_reject_unknown_vendor_field_and_compound_values():
    with pytest.raises(ValueError, match="^field is not allowed or has a non-scalar value$"):
        validate_fields("cambium", ["password"])
    with pytest.raises(ValueError, match="^field is not allowed or has a non-scalar value$"):
        require_scalar_fields(
            {"systemConfigDeviceName": {"nested": "value"}},
            ["systemConfigDeviceName"],
        )


def test_read_handler_blocks_password_changes():
    class FakeHandler:
        def _change_default_password(self):
            raise AssertionError("original password change called")

        def change_password(self):
            raise AssertionError("original password change called")

        def set_password(self):
            raise AssertionError("original password change called")

        def _apply_management_password(self):
            raise AssertionError("original password change called")

        async def connect(self):
            self._change_default_password()

    handler = FakeHandler()
    block_password_changes(handler)
    import asyncio

    with pytest.raises(
        RuntimeError,
        match="^password changes are disabled in bench_read_fields$",
    ):
        asyncio.run(handler.connect())
