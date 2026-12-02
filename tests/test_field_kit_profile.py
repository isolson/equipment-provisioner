from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import yaml
from fastapi.testclient import TestClient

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
    assert "AllowedIPs = REPLACE_WITH_MANAGEMENT_PREFIX" in tunnel
    assert "192.168.88.0/24" not in tunnel
    assert "169.254.0.0/16" not in tunnel
