"""Wired-mode changes must preserve management and refuse unrelated layouts."""
from unittest.mock import AsyncMock
import pytest
from provisioner.handlers.mikrotik import MikrotikHandler


def state(mode="router"):
    result = dict(model="hEX S", architecture="arm", bridges=1, standard_bridge=1,
                  ethernet_ports=6, lan_bridged=5, nat_rules=1, standard_nat=1,
                  dhcp_servers=1, standard_dhcp_server=1, dhcp_clients=1,
                  wan_dhcp_client=1, management_address=1, fleet_scripts=0,
                  mode=mode, firmware="7.23.5")
    switch = mode == "switch"
    result.update(wan_bridged=int(switch), nat_enabled=int(not switch),
                  dhcp_servers_enabled=int(not switch), dhcp_clients_enabled=int(not switch),
                  forward_ipv4="no" if switch else "yes", forward_ipv6="no" if switch else "yes")
    return result


def handler():
    return MikrotikHandler("192.0.2.1", {}, interface="test0")


@pytest.mark.asyncio
@pytest.mark.parametrize("key,value", [("architecture", "mmips"), ("bridges", 2),
    ("lan_bridged", 4), ("standard_nat", 0), ("fleet_scripts", 1), ("management_address", 0)])
async def test_unrecognized_layout_never_writes(key, value):
    h = handler()
    before = state()
    before[key] = value
    h.network_mode_state = AsyncMock(return_value=before)
    h._run_command = AsyncMock()
    with pytest.raises(ValueError):
        await h.apply_network_mode("switch")
    h._run_command.assert_not_awaited()



@pytest.mark.asyncio
async def test_qualified_layout_delegates_to_business_executor(monkeypatch):
    from provisioner.handlers import mikrotik_business
    h = handler()
    h.network_mode_state = AsyncMock(return_value=state())
    executor = AsyncMock(return_value={"profile": "business-v1", "mode": "switch"})
    monkeypatch.setattr(mikrotik_business, "apply", executor)
    assert (await h.apply_network_mode("switch"))["profile"] == "business-v1"
    executor.assert_awaited_once_with(h, "switch")


@pytest.mark.asyncio
async def test_correct_business_profile_is_read_only(monkeypatch, tmp_path):
    from provisioner.handlers import mikrotik_business
    from types import SimpleNamespace

    h = handler()
    h._device_info = SimpleNamespace()
    monkeypatch.setattr(mikrotik_business, "DISCOVERY_ROOT", tmp_path)
    mikrotik_business.remember_switch(h.interface, {"aa:bb:cc:00:00:01"})
    before = state("router")
    before.update(profile="business-v1", checks={"physical_ports":True,"policy":True})
    h.network_mode_state = AsyncMock(return_value=before)
    executor = AsyncMock()
    monkeypatch.setattr(mikrotik_business,"apply",executor)
    assert await h.apply_network_mode("router") == before
    executor.assert_not_awaited()
    assert await mikrotik_business.rediscover_switch(h.interface) is None


@pytest.mark.asyncio
async def test_drifted_profile_requires_reapply(monkeypatch):
    from provisioner.handlers import mikrotik_business
    h = handler()
    before = state("router")
    before.update(profile="business-v1", checks={"physical_ports":True,"policy":False})
    h.network_mode_state = AsyncMock(return_value=before)
    executor = AsyncMock(return_value={"mode":"router"})
    monkeypatch.setattr(mikrotik_business,"apply",executor)
    await h.apply_network_mode("router")
    executor.assert_awaited_once()


@pytest.mark.asyncio
async def test_missing_readback_never_passes():
    from provisioner.handlers import mikrotik_business
    h = handler()
    h._run_command = AsyncMock(return_value="physical_ports=true")
    result = await mikrotik_business.read_state(h,"router")
    assert result["checks"]["physical_ports"]
    assert not all(result["checks"].values())


@pytest.mark.asyncio
async def test_business_post_apply_source_uses_host_route_without_connected_subnet(monkeypatch):
    from types import SimpleNamespace
    from provisioner.handlers import mikrotik_business

    process = SimpleNamespace(returncode=0, communicate=AsyncMock())
    run = AsyncMock(return_value=process)
    monkeypatch.setattr(mikrotik_business.asyncio, "create_subprocess_exec", run)

    await mikrotik_business.ensure_source(handler())

    run.assert_awaited_once_with(
        "ip", "address", "replace", "192.168.10.254/32", "dev", "test0",
        "noprefixroute", stdout=mikrotik_business.asyncio.subprocess.PIPE,
        stderr=mikrotik_business.asyncio.subprocess.PIPE,
    )


def test_switch_profile_has_no_routing_or_dhcp_server():
    from provisioner.handlers.mikrotik_business import profile_text
    text = profile_text("switch")
    assert "ip-forward=no" in text
    assert "dhcp-internal" not in text
    assert "action=masquerade" not in text
    assert "poe-out=forced-on" not in text


def test_switch_profile_preserves_trusted_uplink_and_access_ports():
    from provisioner.handlers.mikrotik_business import check_expressions, profile_text

    text = profile_text("switch")
    assert "192.168.10.2/24" in text
    assert "dhcp-snooping=yes" in text
    trusted = [line for line in text.splitlines() if "trusted=yes" in line]
    assert len(trusted) == 1 and "interface=ether1 " in trusted[0]
    checks = check_expressions("switch")
    assert "dhcp-snooping=yes" in checks["bridge"]
    assert "trusted=yes" in checks["trusted_uplink"]
    for port in ("ether3", "sfp1"):
        line = next(line for line in text.splitlines() if "interface=" + port + " " in line)
        assert "frame-types=admit-only-untagged-and-priority-tagged" in line
        assert "admit-only-untagged-and-priority-tagged" in checks["access_" + port]
    for vlan in (20, 40, 70):
        assert f"vlan-ids={vlan} tagged=ether1,ether2,ether4,ether5" in text
        assert "ether1;ether2;ether4;ether5" in checks[f"vlan_{vlan}_tagged"]


@pytest.mark.asyncio
async def test_changed_switch_import_rejected_before_contact(monkeypatch, tmp_path):
    from provisioner.handlers import mikrotik_business as business

    name = "business-switch.rsc"
    text = (business.PROFILE_ROOT / name).read_text()
    (tmp_path / name).write_text(text.replace("dhcp-snooping=yes", "dhcp-snooping=no"))
    monkeypatch.setattr(business, "PROFILE_ROOT", tmp_path)
    monkeypatch.setattr(business, "ensure_source", AsyncMock())
    h = handler()
    h.get_info = AsyncMock()
    with pytest.raises(ValueError, match="Unqualified business switch import"):
        await business.apply(h, "switch")
    business.ensure_source.assert_not_awaited()
    h.get_info.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("managed", [True, False])
async def test_unqualified_firmware_never_reaches_executor(monkeypatch, managed):
    from provisioner.handlers import mikrotik_business as business

    before = state()
    before["firmware"] = "7.23.8 (stable)"
    if managed:
        before.update(profile="business-v1", checks={"physical_ports": True})
    h = handler()
    h.network_mode_state = AsyncMock(return_value=before)
    monkeypatch.setattr(business, "apply", AsyncMock())
    with pytest.raises(ValueError, match="Unqualified"):
        await h.apply_network_mode("switch")
    business.apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_readback_reports_connected_address():
    from provisioner.handlers import mikrotik_business
    h = handler()
    h.ip = "192.168.10.37"
    h._run_command = AsyncMock(return_value="")
    assert (await mikrotik_business.read_state(h, "switch"))["management_ip"] == "192.168.10.37"


@pytest.mark.asyncio
async def test_find_switch_matches_mac_and_skips_router_and_source(monkeypatch):
    from provisioner.handlers import mikrotik_business
    probed = []

    async def fake_arp(interface, ip, limit):
        probed.append(ip)
        return {"192.168.10.37": "aa:bb:cc:00:00:01",
                "192.168.10.38": "de:ad:be:ef:00:01"}.get(ip)

    monkeypatch.setattr(mikrotik_business, "_arp_mac", fake_arp)
    found = await mikrotik_business._switch_replies("test0", {"aa:bb:cc:00:00:01"})
    assert found == [("192.168.10.37", "aa:bb:cc:00:00:01")]
    assert "192.168.10.1" not in probed
    assert "192.168.10.254" not in probed
    assert len(probed) == 252


@pytest.mark.asyncio
async def test_switch_login_failure_does_not_target_router(monkeypatch):
    from provisioner.handlers import mikrotik_business
    monkeypatch.setattr(mikrotik_business, "ensure_source", AsyncMock())
    h = handler()
    h.ip = "192.168.10.37"
    h.connect = AsyncMock(return_value=False)
    assert not await h.connect_network_mode()
    h.connect.assert_awaited_once()
    assert h.ip == "192.168.10.37"


def test_business_profile_rejects_other_firmware():
    before=state()
    before.update(profile="business-v1",firmware="7.24.2",checks={"physical_ports":True})
    with pytest.raises(ValueError):
        handler().validate_network_mode_layout(before)


def test_private_key_store_permissions(tmp_path, monkeypatch):
    import stat
    from provisioner.handlers import mikrotik_business as business
    monkeypatch.setattr(business,"SECRET_ROOT",tmp_path / "secrets")
    path=business._secret_file("TEST-DEVICE")
    business._save_secrets(path,{"test":"private-test-value"})
    assert stat.S_IMODE(path.stat().st_mode)==0o600
    assert stat.S_IMODE(path.parent.stat().st_mode)==0o700
    assert "TEST-DEVICE" not in path.name


@pytest.mark.asyncio
async def test_unknown_advanced_option_never_contacts_device():
    h=handler()
    h._run_command=AsyncMock()
    with pytest.raises(ValueError):
        await h.apply_network_mode_advanced({"unknown":True})
    h._run_command.assert_not_awaited()


def test_replacement_keeps_dynamic_firewall_counters():
    from provisioner.handlers.mikrotik_business import CLEANUP
    assert "/ip firewall filter remove [find where dynamic=no]" in CLEANUP
    assert "/interface bridge vlan remove [find where dynamic=no]" in CLEANUP
    assert "/interface wireguard" not in CLEANUP
    assert "/user" not in CLEANUP


@pytest.mark.parametrize("ip", ["192.168.88.1", "192.168.10.1", "192.168.10.2", "192.168.10.37"])
def test_management_discovery_uses_existing_isolated_source(ip):
    assert MikrotikHandler.discovery_arp_source(ip)=="192.168.88.11"
    assert MikrotikHandler.discovery_arp_source("169.254.1.1") is None
    assert MikrotikHandler.discovery_arp_source("192.168.10.254") is None
    assert MikrotikHandler.discovery_arp_source("not-an-address") is None


@pytest.mark.asyncio
async def test_switch_reapply_refreshes_discovery_without_import(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from provisioner.handlers import mikrotik_business as business

    monkeypatch.setattr(business, "DISCOVERY_ROOT", tmp_path)
    h = handler()
    before = state("switch")
    before.update(profile="business-v1", checks={"physical_ports": True})
    h.network_mode_state = AsyncMock(return_value=before)
    h._device_info = SimpleNamespace(mac_address="AA:BB:CC:00:00:01")
    h._run_command = AsyncMock()
    assert await h.apply_network_mode("switch") == before
    h._run_command.assert_not_awaited()
    replies = AsyncMock(return_value=[])
    monkeypatch.setattr(business, "_switch_replies", replies)
    assert await business.rediscover_switch("test0") is None
    replies.assert_awaited_once_with("test0", {"aa:bb:cc:00:00:01"})
    replies.return_value = [("192.168.10.37", "aa:bb:cc:00:00:01"),
                            ("192.168.10.38", "aa:bb:cc:00:00:01")]
    with pytest.raises(ValueError, match="Multiple addresses"):
        await business.rediscover_switch("test0")


@pytest.mark.asyncio
async def test_direct_executor_rejects_unqualified_firmware_before_upload(monkeypatch):
    from types import SimpleNamespace
    from provisioner.handlers import mikrotik_business as business

    h = handler()
    h.get_info = AsyncMock(return_value=SimpleNamespace(
        model="hEX S", hardware_version="arm", firmware_version="7.23.8", serial_number="TEST",
    ))
    monkeypatch.setattr(business, "ensure_source", AsyncMock())
    with pytest.raises(ValueError, match="Unqualified"):
        await business.apply(h, "switch")
