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
async def test_reboot_command_failure_is_failed():
    handler = make_handler()
    async def fail_reboot():
        return False
    handler.reboot = fail_reboot
    result = await reboot_and_verify(handler)
    assert result.status is ActionStatus.FAILED


@pytest.mark.asyncio
async def test_wait_timeout_is_unknown():
    handler = make_handler()
    async def never_returns(timeout=180):
        await asyncio.Event().wait()
    handler.wait_for_reboot = never_returns
    result = await reboot_and_verify(handler, timeout=0.01)
    assert result.status is ActionStatus.UNKNOWN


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
async def test_dry_run_does_not_reboot():
    handler = make_handler()
    async def unexpected_reboot():
        raise AssertionError("dry-run called reboot")
    handler.reboot = unexpected_reboot
    result = await reboot_and_verify(handler, dry_run=True)
    assert result.status is ActionStatus.VERIFIED
