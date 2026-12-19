from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import yaml
from fastapi.testclient import TestClient

from provisioner import main
from provisioner.config import Config
from provisioner.main import Provisioner
from provisioner.port_manager import PortManager
from provisioner.web import api


ROOT = Path(__file__).resolve().parents[1]


def test_field_kit_profile_has_safe_single_port_network():
    profile = yaml.safe_load((ROOT / "configs/field-kit.yaml").read_text())
    config = Config.model_validate(profile)

    assert config.network.mode == "simple"
    assert config.provisioning.auto_provision is False
    assert config.features.netinstall_enabled is False
    assert "192.168.10.0/24" not in config.simple_mode.subnet

    port_manager = PortManager(setup_vlans=False)
    port_manager._generate_port_configs()
    sources = port_manager.ports[1].secondary_ips
    assert "192.168.88.11/32" in sources
    assert "192.168.10.2/24" not in sources


@pytest.mark.asyncio
async def test_field_kit_keeps_detection_and_manual_start_when_auto_provision_is_off(
    monkeypatch,
):
    profile = yaml.safe_load((ROOT / "configs/field-kit.yaml").read_text())
    config = Config.model_validate(profile)
    provisioner = Provisioner(config)
    provisioner._run_port_provisioning = AsyncMock()
    monkeypatch.setattr("provisioner.display.get_display", lambda: None)

    await provisioner._on_port_device_detected(1, "mikrotik", "192.168.88.1")
    provisioner._run_port_provisioning.assert_not_awaited()

    state = SimpleNamespace(business_switch_job=None)

    class Ports:
        port_states = {1: state}

        def get_port_status(self):
            return {
                1: {
                    "device_detected": True,
                    "device_type": "mikrotik",
                    "device_ip": "192.168.88.1",
                    "provisioning": False,
                }
            }

    manual_start = AsyncMock()
    monkeypatch.setattr(api, "_run_provisioning", manual_start)
    from provisioner.web.app import create_app

    client = TestClient(create_app(provisioner=SimpleNamespace(
        config=config, port_manager=Ports()
    )))
    response = client.post("/api/provision", json={"port_number": 1})

    assert response.status_code == 200
    manual_start.assert_awaited_once()


def test_field_kit_firewall_blocks_forwarding_and_limits_ui_to_tunnel():
    rules = (ROOT / "configs/field-kit.nft").read_text()
    tunnel = (ROOT / "configs/field-kit-wg.conf").read_text()

    assert "policy drop" in rules
    assert 'iifname "device0" drop' in rules
    assert 'oifname "device0" drop' in rules
    assert 'iifname "wg-management" oifname "lte0" drop' in rules
    assert 'iifname "lte0" oifname "wg-management" drop' in rules
    assert 'iifname "lte0" ct state established,related accept' in rules
    assert 'iifname "lte0" drop' in rules
    assert "table bridge field_kit_bridge" in rules
    assert 'oifname "device0" drop' in rules
    assert 'iifname "device0" tcp dport 8080 drop' in rules
    assert 'iifname != "wg-management" tcp dport 8080 drop' in rules
    assert rules.index('iifname != "wg-management" tcp dport 8080 drop') < (
        rules.index('iifname "lte0" ct state established,related accept')
    )
    assert "PrivateKey" not in tunnel
    assert "PostUp = wg set %i private-key /etc/wireguard/field-kit.key" in tunnel
    assert "AllowedIPs = REPLACE_WITH_MANAGEMENT_PREFIX" in tunnel
    assert "192.168.88.0/24" not in tunnel
    assert "169.254.0.0/16" not in tunnel


def test_netinstall_api_rejects_request_when_disabled(monkeypatch):
    config = Config()
    config.features.netinstall_enabled = False
    run_netinstall = AsyncMock()
    monkeypatch.setattr(api, "_run_netinstall", run_netinstall)
    from provisioner.web.app import create_app

    client = TestClient(create_app(provisioner=SimpleNamespace(
        config=config, port_manager=SimpleNamespace()
    )))
    response = client.post("/api/netinstall", json={"port_number": 1})

    assert response.status_code == 403
    run_netinstall.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_setup_registers_bootp_callback_only_when_netinstall_enabled(
    monkeypatch, tmp_path, enabled
):
    config = Config()
    config.data.local_path = str(tmp_path)
    config.gpio.enabled = False
    config.features.netinstall_enabled = enabled
    monkeypatch.setattr(main, "init_db", AsyncMock())
    monkeypatch.setattr(main, "init_notifier", lambda **kwargs: None)
    store = SimpleNamespace(
        ensure_directories=lambda: None,
        templates_path=tmp_path,
        firmware_path=tmp_path,
        local_path=tmp_path,
    )
    monkeypatch.setattr(main, "init_store", lambda path: store)
    monkeypatch.setattr(main, "init_mode_config_manager", lambda path: None)
    monkeypatch.setattr(main, "FirmwareManager", lambda **kwargs: object())
    monkeypatch.setattr(main, "init_firmware_checker", lambda **kwargs: object())
    monkeypatch.setattr(main, "get_notifier", lambda: None)
    monkeypatch.setattr(main.telemetry, "init", lambda analytics: None)

    class FakePortManager:
        bootp_callback = None

        async def setup(self):
            pass

        def on_device_detected(self, callback):
            pass

        def on_device_in_bootp(self, callback):
            self.bootp_callback = callback

    port_manager = FakePortManager()
    monkeypatch.setattr(main, "init_port_manager", lambda **kwargs: port_manager)

    provisioner = Provisioner(config)
    await provisioner.setup()

    assert (port_manager.bootp_callback is not None) is enabled
