import pytest

from scripts.bench_poe_cycle import parse_args as parse_poe_args, switch_name_for_port
from scripts.bench_read_fields import (
    interface_for_port,
    parse_args as parse_fields_args,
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
        validate_fields(["systemPassword"])
