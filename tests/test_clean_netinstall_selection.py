import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from provisioner.port_manager import PortManager
from provisioner.handlers.mikrotik import MikrotikHandler
from provisioner.web.api import _select_npk_for_version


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
