import asyncio

import pytest

from provisioner.handlers.mock import MockHandler
from provisioner.self_heal import ActionStatus, reboot_and_verify


def make_handler():
    handler = MockHandler("192.0.2.10", {"username": "admin", "password": ""}, "cambium")
    handler._delay_range = (0, 0)
    handler._reboot_time = 0
    return handler


@pytest.mark.asyncio
async def test_reboot_is_verified_with_matching_readbacks():
    handler = make_handler()
    result = await reboot_and_verify(handler, timeout=1)
    assert result.status is ActionStatus.VERIFIED
    assert result.readbacks["device_info_firmware"] == result.readbacks["firmware_version"]
    assert "total" in result.timings


@pytest.mark.asyncio
async def test_reboot_command_failure_is_unknown():
    handler = make_handler()
    async def fail_reboot():
        return False
    handler.reboot = fail_reboot
    result = await reboot_and_verify(handler)
    assert result.status is ActionStatus.UNKNOWN
    assert result.snapshot["serial_number"]


@pytest.mark.asyncio
async def test_wait_timeout_is_unknown():
    handler = make_handler()
    async def never_returns(timeout=180):
        await asyncio.Event().wait()
    handler.wait_for_reboot = never_returns
    result = await reboot_and_verify(handler, timeout=0.01)
    assert result.status is ActionStatus.UNKNOWN


@pytest.mark.asyncio
async def test_wait_returning_false_is_unknown():
    handler = make_handler()
    async def wait_expired(timeout=180):
        return False
    handler.wait_for_reboot = wait_expired
    result = await reboot_and_verify(handler, timeout=1)
    assert result.status is ActionStatus.UNKNOWN
    assert result.error == "radio did not return before timeout; outcome is unknown"


@pytest.mark.asyncio
async def test_different_readbacks_fail_verification():
    handler = make_handler()
    original = handler.get_firmware_version
    async def different_version():
        await original()
        return "different"
    handler.get_firmware_version = different_version
    result = await reboot_and_verify(handler)
    assert result.status is ActionStatus.FAILED


@pytest.mark.asyncio
async def test_reconnect_runs_after_reboot_wait():
    handler = make_handler()
    calls = []
    connect = handler.connect
    reboot = handler.reboot
    wait = handler.wait_for_reboot

    async def record_connect():
        calls.append("connect")
        return await connect()

    async def record_reboot():
        calls.append("reboot")
        return await reboot()

    async def record_wait(timeout=180):
        calls.append("wait")
        return await wait(timeout)

    handler.connect = record_connect
    handler.reboot = record_reboot
    handler.wait_for_reboot = record_wait
    result = await reboot_and_verify(handler, timeout=1)

    assert result.status is ActionStatus.VERIFIED
    assert calls == ["connect", "reboot", "wait", "connect"]


@pytest.mark.asyncio
async def test_identity_mismatch_fails_verification():
    handler = make_handler()
    get_info = handler.get_info
    calls = 0

    async def changed_identity():
        nonlocal calls
        calls += 1
        info = await get_info()
        if calls == 2:
            info.serial_number = "different-radio"
        return info

    handler.get_info = changed_identity
    result = await reboot_and_verify(handler, timeout=1)

    assert result.status is ActionStatus.FAILED
    assert result.error == "radio identity changed after reboot"


@pytest.mark.asyncio
async def test_dry_run_does_not_reboot():
    handler = make_handler()
    async def unexpected_reboot():
        raise AssertionError("dry-run called reboot")
    handler.reboot = unexpected_reboot
    result = await reboot_and_verify(handler, dry_run=True)
    assert result.status is ActionStatus.VERIFIED
