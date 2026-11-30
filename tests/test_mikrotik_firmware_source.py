"""Tests for MikroTik firmware source behavior."""

import pytest

from provisioner.firmware_sources.mikrotik import MikrotikFirmwareSource, latest_known_version


@pytest.mark.asyncio
async def test_mikrotik_source_defaults_to_long_term_channel(monkeypatch):
    source = MikrotikFirmwareSource({"models": ["arm", "mipsbe"]})

    async def fake_fetch(_session, _channel):
        return "7.20.8", "2026-02-07"

    async def fake_exists(_session, url):
        return "routeros-arm-7.20.8.npk" in url

    monkeypatch.setattr(source, "_fetch_latest_version", fake_fetch)
    monkeypatch.setattr(source, "_firmware_url_exists", fake_exists)

    updates = await source.check_for_updates()

    assert len(updates) == 1
    assert updates[0].model == "arm"
    assert updates[0].version == "7.20.8"
    assert updates[0].channel == "long-term"


@pytest.mark.asyncio
async def test_mikrotik_source_includes_wifi_qcom_for_ax_architectures(monkeypatch):
    source = MikrotikFirmwareSource({"channel": "stable", "models": ["arm", "mipsbe"]})

    async def fake_fetch(_session, channel):
        assert channel in ("stable", "long-term")
        return ("7.22.2" if channel == "stable" else "7.20.8"), "2026-05-01"

    async def fake_exists(_session, url):
        return (
            "routeros-arm-7.22.2.npk" in url
            or "routeros-mipsbe-7.22.2.npk" in url
            or "wifi-qcom-7.22.2-arm.npk" in url
        )

    monkeypatch.setattr(source, "_fetch_latest_version", fake_fetch)
    monkeypatch.setattr(source, "_firmware_url_exists", fake_exists)

    updates = await source.check_for_updates()

    filenames = {update.filename for update in updates}
    assert "routeros-arm-7.22.2.npk" in filenames
    assert "routeros-mipsbe-7.22.2.npk" in filenames
    assert "wifi-qcom-7.22.2-arm.npk" in filenames


@pytest.mark.asyncio
async def test_mikrotik_source_accepts_lts_alias(monkeypatch):
    source = MikrotikFirmwareSource({"channel": "lts", "models": ["arm64"]})

    async def fake_fetch(_session, channel):
        assert channel in ("long-term", "stable")
        return "7.20.8", "2026-02-07"

    async def fake_exists(_session, _url):
        return True

    monkeypatch.setattr(source, "_fetch_latest_version", fake_fetch)
    monkeypatch.setattr(source, "_firmware_url_exists", fake_exists)

    updates = await source.check_for_updates()

    assert {update.filename for update in updates} == {
        "routeros-arm64-7.20.8.npk",
        "wifi-qcom-7.20.8-arm64.npk",
    }
    # routeros keys the manifest by bare arch; the wifi driver gets its own
    # "<package>-<arch>" key so it doesn't collide with (and get skipped by)
    # the routeros arch entry on later checks.
    models = {update.filename: update.model for update in updates}
    assert models["routeros-arm64-7.20.8.npk"] == "arm64"
    assert models["wifi-qcom-7.20.8-arm64.npk"] == "wifi-qcom-arm64"
    assert all(update.channel == "long-term" for update in updates)


@pytest.mark.asyncio
async def test_mikrotik_source_maps_release_alias_to_stable(monkeypatch):
    source = MikrotikFirmwareSource({"channel": "release", "models": ["all"]})

    async def fake_fetch(_session, channel):
        assert channel in ("stable", "long-term")
        return ("7.21.2" if channel == "stable" else "7.20.8"), "2026-02-07"

    async def fake_exists(_session, url):
        return "routeros-arm64-7.21.2.npk" in url

    monkeypatch.setattr(source, "_fetch_latest_version", fake_fetch)
    monkeypatch.setattr(source, "_firmware_url_exists", fake_exists)

    updates = await source.check_for_updates()

    assert len(updates) == 1
    assert updates[0].model == "arm64"
    assert updates[0].channel == "stable"
    assert latest_known_version("stable") == "7.21.2"
