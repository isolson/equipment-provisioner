"""Local checks for TSW202 registration and its runner integration."""

import asyncio
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from provisioner.fingerprint import DeviceFingerprinter, DeviceType
from provisioner.firmware_sources.teltonika import TeltonikaFirmwareSource
from provisioner.handlers.teltonika import (
    FIRMWARE,
    READBACK_CHECK_COUNT,
    TeltonikaHandler,
    _run_isolated,
)


def _load_runner():
    path = Path(__file__).resolve().parents[1] / "scripts/tsw202_business_switch.py"
    spec = importlib.util.spec_from_file_location("tsw202_business_switch_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_tsw202_oui_routes_to_handler_for_namespace_model_check():
    result = asyncio.run(DeviceFingerprinter().fingerprint("192.168.1.2", "20:97:27:00:00:01"))

    assert result.device_type is DeviceType.TELTONIKA
    assert result.model is None


def test_tsw202_missing_label_password_requests_credentials():
    handler = TeltonikaHandler("192.168.1.2", {"username": "admin", "password": ""})
    handler.business_switch_site = "lakeview"
    handler.business_switch_unit = 2

    result = asyncio.run(handler.provision())

    assert not result.success
    assert result.needs_credentials
    assert "label credentials" in result.error_message


def test_tsw202_firmware_source_matches_profile():
    entries = asyncio.run(TeltonikaFirmwareSource({}).check_for_updates())

    assert len(entries) == 1
    assert entries[0].version == FIRMWARE["version"]
    assert entries[0].filename == FIRMWARE["filename"]
    assert entries[0].download_url == FIRMWARE["url"]
    assert entries[0].extra["md5"] == FIRMWARE["md5"]


def test_runner_without_serial_requires_unique_pin_before_login(monkeypatch, tmp_path):
    runner = _load_runner()
    parsed_args = runner.parse_args(["--cred-file", "unused", "--unit", "2"])
    assert parsed_args.serial is None
    fingerprint = "a" * 64
    args = SimpleNamespace(
        dry_run=False,
        unit=2,
        site="lakeview",
        cred_file="unused",
        serial=None,
        pin_file=str(tmp_path / "pins.json"),
        trust_new_cert=False,
        cert_sha256=None,
    )

    class FakeApi:
        def __init__(self, host, _username, _password, _fingerprint):
            self.base = "https://" + host

        def login(self):
            return None

        def get(self, path):
            assert path == "/api/system/device/status"
            return {"mnfinfo": {"serial": "BENCH-SERIAL"}}

    monkeypatch.setattr(runner, "load_env", lambda _path: {"TSW202_LABEL_PASSWORD": "test-only"})
    monkeypatch.setattr(runner, "peer_fingerprint", lambda _host: fingerprint)
    monkeypatch.setattr(runner, "probe", lambda _host, _pin: {"device_model": "TSW202"})
    monkeypatch.setattr(runner, "Api", FakeApi)
    with open(runner.DEFAULT_PROFILE) as profile_file:
        profile = json.load(profile_file)

    for pins in ({}, {"BENCH-SERIAL": "b" * 64}, {"A": fingerprint, "B": fingerprint}):
        runner._write_pins(args.pin_file, pins)
        with monkeypatch.context() as patch:
            patch.setattr(runner, "Api", lambda *_: pytest.fail("must not send credentials"))
            with pytest.raises(runner.CertificatePinError, match="no unique approved TLS pin"):
                runner.Runner(args, profile).connect()
        assert runner._read_pins(args.pin_file) == pins

    runner._write_pins(args.pin_file, {"OTHER": fingerprint})
    with pytest.raises(runner.StepError, match="authenticated device serial"):
        runner.Runner(args, profile).connect()
    args.serial = None
    runner._write_pins(args.pin_file, {"BENCH-SERIAL": fingerprint})
    instance = runner.Runner(args, profile)
    assert instance.connect() == "192.168.10.3"
    assert args.serial == "BENCH-SERIAL"
    assert json.loads(Path(args.pin_file).read_text()) == {"BENCH-SERIAL": fingerprint}

    args.serial = None
    args.cert_sha256 = fingerprint
    runner._write_pins(args.pin_file, {"BENCH-SERIAL": "b" * 64})
    with pytest.raises(runner.CertificatePinError, match="conflicts"):
        runner.Runner(args, profile).connect()
    assert runner._read_pins(args.pin_file) == {"BENCH-SERIAL": "b" * 64}


def test_handler_runs_tool_in_subprocess_retries_drop_and_removes_credentials(
    monkeypatch, tmp_path
):
    handler = TeltonikaHandler(
        "192.168.1.2", {"username": "admin", "password": "test-only"}, "eth0.1991"
    )
    credential_dir = tmp_path / "run"
    credential_dir.mkdir(mode=0o700)
    monkeypatch.setattr("provisioner.handlers.teltonika.CREDENTIAL_DIR", credential_dir)
    calls = []
    output = _passing_readback_output()
    assert TeltonikaHandler._readbacks_passed(output)
    assert not TeltonikaHandler._readbacks_passed("RESULT: PASS")

    class Completed:
        returncode = 0
        stdout = output

    def fake_run(command, interface):
        assert interface == "eth0.1991"
        calls.append(command)
        assert "--serial" not in command
        assert "--pin-file" not in command
        assert command[command.index("--backup-dir") + 1].startswith("/var/lib/provisioner/bench-evidence/")
        assert "--unit" in command and command[command.index("--unit") + 1] == "2"
        assert command[command.index("--iface") + 1] == "eth0.1991"
        credential_path = Path(command[command.index("--cred-file") + 1])
        assert credential_path.exists()
        assert credential_path.stat().st_mode & 0o777 == 0o600
        assert "TSW202_LABEL_PASSWORD=" in credential_path.read_text()
        if len(calls) == 1:
            return SimpleNamespace(returncode=1, stdout="RemoteDisconnected")
        return Completed()

    monkeypatch.setattr("provisioner.handlers.teltonika._run_isolated", fake_run)
    result = handler._run_profile("lakeview", 2, "admin", "test-only", "/var/tmp/tsw202")

    assert len(calls) == 2
    assert calls[0] == calls[1]
    assert result == output
    assert list(credential_dir.iterdir()) == []


def _passing_readback_output():
    checks = ["check {}".format(index) for index in range(READBACK_CHECK_COUNT)]
    sections = []
    for number in (1, 2):
        sections.append("read-back {}:".format(number))
        sections.extend("  PASS  {}".format(name) for name in checks)
    sections.append("RESULT: PASS")
    return "\n".join(sections)


@pytest.fixture
def kiosk_process(monkeypatch):
    monkeypatch.setattr("select.select", lambda readers, *_: (readers, [], []))
    popen = MagicMock()
    job = popen.return_value.__enter__.return_value
    monkeypatch.setattr("subprocess.Popen", popen)
    return popen, job


def test_kiosk_attaches_vlan_to_systemd_runner_before_start(monkeypatch, kiosk_process):
    popen, job = kiosk_process
    job.stdout = io.StringIO("READY 321\n")
    job.returncode = 0
    job.communicate.return_value = (_passing_readback_output(), None)
    samefile = MagicMock(return_value=False)
    monkeypatch.setattr("os.path.samefile", samefile)

    def attach(command, **kwargs):
        job.communicate.assert_not_called()
        launch = popen.call_args.args[0]
        assert launch[0] == "systemd-run"
        assert "--property=PrivateNetwork=yes" in launch
        assert "--property=CapabilityBoundingSet=CAP_NET_ADMIN" in launch
        assert "--collect" in launch
        link = launch[launch.index("--private-link") + 1]
        assert command == [
            "ip",
            "link",
            "add",
            "link",
            "eth0.1991",
            "name",
            link,
            "netns",
            "/proc/321/ns/net",
            "type",
            "macvlan",
            "mode",
            "bridge",
        ]
        assert kwargs["check"]

    monkeypatch.setattr("subprocess.run", attach)
    result = _run_isolated(["python", "runner"], "eth0.1991")
    samefile.assert_called_once_with("/proc/321/ns/net", "/proc/self/ns/net")
    job.communicate.assert_called_once_with(input="attached\n", timeout=1800)
    assert TeltonikaHandler._readbacks_passed(result.stdout)


@pytest.mark.parametrize("ready", ["", "READY 321\n"])
def test_kiosk_refuses_missing_or_shared_namespace(monkeypatch, ready, kiosk_process):
    _, job = kiosk_process
    job.stdout = io.StringIO(ready)
    monkeypatch.setattr("os.path.samefile", lambda *_: True)
    monkeypatch.setattr("subprocess.run", lambda *_a, **_kw: pytest.fail("must not attach"))
    with pytest.raises(RuntimeError, match="TSW202"):
        _run_isolated(["python", "runner"], "eth0.1991")
    job.communicate.assert_not_called()


def test_kiosk_bounds_runner_startup(monkeypatch, kiosk_process):
    _, job = kiosk_process
    monkeypatch.setattr("select.select", lambda *_: ([], [], []))
    with pytest.raises(RuntimeError, match="did not start"):
        _run_isolated(["python", "runner"], "eth0.1991")
    job.kill.assert_called_once()
    job.communicate.assert_not_called()


@pytest.mark.parametrize(
    "ack, links, success",
    [
        ("", ["lo"], False),
        ("attached\n", ["lo", "wrong"], False),
        ("attached\n", ["lo", "tsw1", "other"], False),
        ("attached\n", ["lo", "tsw1"], True),
    ],
)
def test_private_runner_checks_link_before_credentials(monkeypatch, ack, links, success):
    runner = _load_runner()
    interfaces = iter([["lo"], links])
    monkeypatch.setattr(runner.socket, "if_nameindex", lambda: list(enumerate(next(interfaces))))
    monkeypatch.setattr(runner.sys, "stdin", io.StringIO(ack))
    commands = []
    monkeypatch.setattr(runner, "_run", commands.append)
    monkeypatch.setattr(runner.time, "sleep", lambda _: None)

    def read_credentials(_):
        assert success
        assert commands[-2:] == [
            ["ip", "link", "set", "tsw1", "up"],
            ["ip", "link", "set", "lo", "up"],
        ]
        return {"TSW202_LABEL_PASSWORD": "test-only"}

    monkeypatch.setattr(runner, "load_env", read_credentials)
    monkeypatch.setattr(runner.Runner, "run", lambda self: 0)
    result = runner.main(["--unit", "2", "--cred-file", "unused", "--private-link", "tsw1"])
    if success:
        assert result == 0
        with open(runner.DEFAULT_PROFILE) as profile_file:
            profile = json.load(profile_file)
        addresses = [profile["factory_netns_address"], profile["management"]["netns_address"]]
        assert commands[:2] == [["ip", "addr", "add", addr, "dev", "tsw1"] for addr in addresses]
    else:
        assert result == 1
        assert not commands


def test_overlapping_runners_remove_only_their_own_namespace(monkeypatch):
    runner = _load_runner()
    commands = []
    monkeypatch.setattr(runner, "_run", lambda cmd, **kw: commands.append(cmd))
    monkeypatch.setattr(runner.time, "sleep", lambda _: None)
    with runner.switch_namespace("eth0.1991", []) as first:
        with runner.switch_namespace("eth0.1992", []) as second:
            assert first != second
            assert not any("del" in cmd for cmd in commands)
        assert commands[-1] == ["ip", "netns", "del", second]
    assert commands[-1] == ["ip", "netns", "del", first]
    links = [cmd for cmd in commands if "macvlan" in cmd]
    assert len({cmd[cmd.index("name") + 1] for cmd in links}) == 2


def test_namespace_cleanup_after_setup_failure(monkeypatch):
    runner = _load_runner()
    commands = []

    def fail_link(cmd, **kwargs):
        commands.append(cmd)
        if "macvlan" in cmd:
            raise OSError("link failed")

    monkeypatch.setattr(runner, "_run", fail_link)
    with pytest.raises(OSError, match="link failed"):
        with runner.switch_namespace("eth0.1991", []):
            pytest.fail("namespace setup should fail")
    assert commands[-1] == ["ip", "netns", "del", commands[0][-1]]
