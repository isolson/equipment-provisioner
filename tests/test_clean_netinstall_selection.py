import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from provisioner.config import Config
from provisioner.port_manager import PortManager
from provisioner.handlers.mikrotik import MikrotikHandler
from provisioner.web.api import _run_clean_netinstall, _select_npk_for_version
from provisioner.web.app import create_app


def test_selection_is_consumed_and_claims_port():
    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    assert manager.arm_netinstall(1, "7.24.5", time.time() + 60)
    assert manager.take_netinstall_selection(1) == ("clean", "7.24.5")
    assert manager.port_states[1].provisioning
    assert manager.take_netinstall_selection(1) is None


def test_selection_expires_and_requires_new_arm():
    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    assert manager.arm_netinstall(1, "7.24.5", time.time() - 1)
    assert manager.take_netinstall_selection(1) is None
    assert manager.port_states[1].netinstall_class is None
    assert manager.port_states[1].clean_netinstall_blocked


def test_selection_survives_reset_power_cycle():
    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    assert manager.arm_netinstall(1, "7.24.5", time.time() + 60)
    manager._clear_port_state_on_disconnect(1)
    state = manager.port_states[1]
    assert state.netinstall_class == "clean"
    assert state.netinstall_version == "7.24.5"
    assert manager._serialize_port_state(state, time.time())["netinstall_class"] == "clean"


def test_cancel_clears_armed_selection():
    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    assert manager.arm_netinstall(1, "7.24.5", time.time() + 60)
    assert manager.cancel_netinstall(1)
    assert manager.take_netinstall_selection(1) is None
    assert not manager.port_states[1].clean_netinstall_blocked


def test_version_selector_returns_all_arches_and_rejects_missing_version(tmp_path):
    names = [
        "routeros-7.24.5-arm.npk",
        "routeros-7.24.5-arm64.npk",
        "routeros-mmips-7.24.5.npk",
        "routeros-7.24.4-arm.npk",
        "wifi-qcom-7.24.5-arm64.npk",
    ]
    for name in names:
        (tmp_path / name).touch()
    selected = _select_npk_for_version(tmp_path, "7.24.5")
    assert {path.rsplit("/", 1)[-1] for path in selected} == {
        "routeros-7.24.5-arm.npk",
        "routeros-7.24.5-arm64.npk",
        "routeros-mmips-7.24.5.npk",
    }
    assert _select_npk_for_version(tmp_path, "7.24.6") == []


async def test_clean_mode_uses_restore_flag_without_scripts(monkeypatch):
    handler = MikrotikHandler(ip="192.168.88.1", credentials={}, interface="eth0.101")
    monkeypatch.setattr(MikrotikHandler, "NETINSTALL_CLI", "netinstall-cli")
    monkeypatch.setattr(Path, "exists", lambda _path: True)
    handler._add_netinstall_addr = AsyncMock(return_value=True)
    handler._remove_netinstall_addr = AsyncMock()
    calls = []

    async def create_process(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(
            returncode=0,
            communicate=AsyncMock(return_value=(b"", b"")),
        )

    monkeypatch.setattr("asyncio.create_subprocess_exec", create_process)
    monkeypatch.setenv("MIKROTIK_NETINSTALL_USE_E", "1")
    monkeypatch.setenv("MIKROTIK_NETINSTALL_NO_R", "1")
    assert await handler.netinstall(
        firmware_paths=["routeros-arm-7.24.5.npk"],
        interface="eth0.101",
        clean=True,
    )
    args = calls[0]
    assert "-r" in args
    assert "-s" not in args
    assert "-sm" not in args
    assert "-e" not in args


@pytest.mark.parametrize("raises", [False, True])
async def test_failed_clean_install_leaves_port_idle_and_isolated(
    tmp_path, monkeypatch, raises
):
    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    manager.arm_netinstall(1, "7.24.5", time.time() + 60)
    selection = manager.take_netinstall_selection(1)
    assert selection == ("clean", "7.24.5")
    (tmp_path / "routeros-arm-7.24.5.npk").touch()
    provisioner = SimpleNamespace(
        port_manager=manager,
        firmware_manager=SimpleNamespace(firmware_path=tmp_path),
    )

    class FakeHandler:
        def __init__(self, **kwargs):
            pass

        async def netinstall(self, **kwargs):
            if raises:
                raise RuntimeError("install failed")
            return False

    monkeypatch.setattr("provisioner.handlers.mikrotik.MikrotikHandler", FakeHandler)
    monkeypatch.setattr("provisioner.web.websocket.notify_port_change", AsyncMock())
    monkeypatch.setattr("provisioner.web.websocket.notify_provisioning_completed", AsyncMock())
    gateway = AsyncMock()
    monkeypatch.setattr("provisioner.web.api._run_netinstall", gateway)
    await _run_clean_netinstall(provisioner, 1, "7.24.5")

    state = manager.port_states[1]
    assert not state.provisioning
    assert state.clean_netinstall_blocked
    assert state.last_result == "failed"
    gateway.assert_not_awaited()


@pytest.mark.parametrize("expired", [False, True])
async def test_bootp_never_falls_back_to_gateway_when_clean_is_blocked(
    monkeypatch, expired
):
    from provisioner.main import Provisioner

    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    if expired:
        manager.arm_netinstall(1, "7.24.5", time.time() - 1)
    else:
        manager.port_states[1].clean_netinstall_blocked = True
    provisioner = Provisioner.__new__(Provisioner)
    provisioner.port_manager = manager
    monkeypatch.setattr("provisioner.display.get_display", lambda: None)
    gateway = AsyncMock()
    monkeypatch.setattr("provisioner.web.api._run_netinstall", gateway)

    await provisioner._on_port_device_in_bootp(1, "74:4d:28:00:00:01")

    gateway.assert_not_awaited()
    assert manager.port_states[1].clean_netinstall_blocked


async def test_first_detection_after_clean_is_isolated_and_clears_block():
    from provisioner.main import Provisioner

    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    manager.port_states[1].clean_netinstall_blocked = True
    provisioner = Provisioner.__new__(Provisioner)
    provisioner.port_manager = manager

    await provisioner._on_port_device_detected(1, "mikrotik", "192.168.88.1")

    assert not manager.port_states[1].clean_netinstall_blocked
    assert manager.port_states[1].provisioning_task is None


def test_netinstall_class_api_validates_packages_version_busy_and_cancel(tmp_path):
    manager = PortManager(num_ports=1)
    manager._generate_port_configs()
    firmware_dir = tmp_path / "mikrotik"
    firmware_dir.mkdir()
    config = Config()
    config.data.local_path = str(tmp_path)
    provisioner = SimpleNamespace(
        config=config,
        port_manager=manager,
        firmware_manager=SimpleNamespace(firmware_path=tmp_path),
    )
    client = TestClient(create_app(provisioner=provisioner))

    missing = client.post(
        "/api/netinstall-class",
        json={"port_number": 1, "netinstall_class": "clean", "version": "7.24.5"},
    )
    assert missing.status_code == 400

    invalid = client.post(
        "/api/netinstall-class",
        json={"port_number": 1, "netinstall_class": "clean", "version": "latest"},
    )
    assert invalid.status_code == 400

    (firmware_dir / "routeros-arm-7.24.5.npk").touch()
    manager.port_states[1].provisioning = True
    busy = client.post(
        "/api/netinstall-class",
        json={"port_number": 1, "netinstall_class": "clean", "version": "7.24.5"},
    )
    assert busy.status_code == 409

    manager.port_states[1].provisioning = False
    assert manager.arm_netinstall(1, "7.24.5", time.time() + 60)
    response = client.post(
        "/api/netinstall-class",
        json={"port_number": 1, "netinstall_class": "cancel"},
    )
    assert response.status_code == 200
    assert manager.port_states[1].netinstall_class is None
    assert manager.port_states[1].netinstall_version is None
