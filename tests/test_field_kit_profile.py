from pathlib import Path

import yaml

from provisioner.config import Config


ROOT = Path(__file__).resolve().parents[1]


def test_field_kit_profile_has_safe_single_port_network():
    profile = yaml.safe_load((ROOT / "configs/field-kit.yaml").read_text())
    config = Config.model_validate(profile)

    assert config.network.mode == "simple"
    assert config.provisioning.auto_provision is False
    assert config.features.netinstall_enabled is False
    assert "192.168.88.11/32" in (ROOT / "provisioner/port_manager.py").read_text()
    assert "192.168.10.2/24" in (ROOT / "provisioner/port_manager.py").read_text()
    assert "192.168.10.0/24" not in str(profile)
    assert "192.168.10.0/24" not in str(config.network.model_dump())


def test_field_kit_firewall_blocks_forwarding_and_limits_ui_to_tunnel():
    rules = (ROOT / "configs/field-kit.nft").read_text()
    tunnel = (ROOT / "configs/field-kit-wg.conf").read_text()

    assert "policy drop" in rules
    assert 'iifname "device0" drop' in rules
    assert 'oifname "device0" drop' in rules
    assert 'iifname "wg-management" oifname "lte0" drop' in rules
    assert 'iifname "lte0" oifname "wg-management" drop' in rules
    assert "table bridge field_kit_bridge" in rules
    assert 'iifname "device0" drop' in rules
    assert 'iifname "device0" tcp dport 8080 drop' in rules
    assert 'iifname != "wg-management" tcp dport 8080 drop' in rules
    assert "AllowedIPs = REPLACE_WITH_MANAGEMENT_PREFIX" in tunnel
    assert "192.168.88.0/24" not in tunnel
    assert "169.254.0.0/16" not in tunnel
