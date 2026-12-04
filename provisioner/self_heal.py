"""Bounded, read-back verified actions for self-healing workflows."""

import asyncio
from dataclasses import asdict, dataclass
from enum import Enum
from time import monotonic
from typing import Any, Dict, Optional


class ActionStatus(str, Enum):
    VERIFIED = "verified"
    FAILED = "failed"
    UNKNOWN = "unknown"


@dataclass
class RebootResult:
    status: ActionStatus
    timings: Dict[str, float]
    readbacks: Dict[str, Optional[str]]
    snapshot: Dict[str, Optional[str]]
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result["status"] = self.status.value
        return result


async def reboot_and_verify(handler, timeout: int = 180, dry_run: bool = False) -> RebootResult:
    """Reboot once and verify identity and firmware within one time budget.

    A timeout or rejected reboot request is ``unknown`` because the request may
    have reached the radio. Dry-run checks login and records the pre-action
    snapshot without rebooting. A reboot is verified only when the same radio
    returns and both firmware read-backs match the snapshot.
    """
    started = monotonic()
    deadline = started + timeout
    timings: Dict[str, float] = {}
    readbacks: Dict[str, Optional[str]] = {
        "serial_number": None,
        "mac_address": None,
        "device_info_firmware": None,
        "firmware_version": None,
    }
    snapshot: Dict[str, Optional[str]] = {
        "serial_number": None,
        "mac_address": None,
        "firmware_version": None,
    }

    def capture_info(info, target):
        target["serial_number"] = info.serial_number
        target["mac_address"] = info.mac_address
        target["firmware_version"] = info.firmware_version

    def same_device():
        identity_fields = ("serial_number", "mac_address")
        known = [key for key in identity_fields if snapshot[key]]
        return bool(known) and all(snapshot[key] == readbacks[key] for key in known)

    async def timed(name, awaitable, limit=None):
        mark = monotonic()
        try:
            remaining = max(0.001, deadline - monotonic())
            bounded = min(limit, remaining) if limit is not None else remaining
            return await asyncio.wait_for(awaitable, timeout=bounded)
        finally:
            timings[name] = round(monotonic() - mark, 3)

    try:
        if not await timed("connect", handler.connect(), timeout):
            return RebootResult(ActionStatus.FAILED, timings, readbacks, snapshot, "login or connection failed")

        before = await timed("snapshot", handler.get_info(), timeout)
        capture_info(before, snapshot)
        if not same_snapshot_available(snapshot):
            return RebootResult(
                ActionStatus.UNKNOWN, timings, readbacks, snapshot,
                "pre-action identity or firmware is unavailable",
            )

        if dry_run:
            return RebootResult(ActionStatus.VERIFIED, timings, readbacks, snapshot)

        if not await timed("reboot", handler.reboot(), timeout):
            return RebootResult(
                ActionStatus.UNKNOWN, timings, readbacks, snapshot,
                "reboot request was not confirmed; outcome is unknown",
            )
        if not await timed("wait_for_reboot", handler.wait_for_reboot(timeout=max(1, int(deadline - monotonic()))), timeout):
            return RebootResult(
                ActionStatus.UNKNOWN, timings, readbacks, snapshot,
                "radio did not return before timeout; outcome is unknown",
            )
        if not await timed("reconnect", handler.connect(), timeout):
            return RebootResult(ActionStatus.FAILED, timings, readbacks, snapshot, "login failed after reboot")

        info = await timed("read_info", handler.get_info(), timeout)
        readbacks["serial_number"] = info.serial_number
        readbacks["mac_address"] = info.mac_address
        readbacks["device_info_firmware"] = info.firmware_version
        readbacks["firmware_version"] = await timed("read_firmware", handler.get_firmware_version(), timeout)
        if not same_device():
            return RebootResult(ActionStatus.FAILED, timings, readbacks, snapshot, "radio identity changed after reboot")
        if readbacks["device_info_firmware"] != snapshot["firmware_version"] or readbacks["firmware_version"] != snapshot["firmware_version"]:
            return RebootResult(ActionStatus.FAILED, timings, readbacks, snapshot, "firmware read-backs do not match the pre-action snapshot")
        return RebootResult(ActionStatus.VERIFIED, timings, readbacks, snapshot)
    except asyncio.TimeoutError:
        return RebootResult(ActionStatus.UNKNOWN, timings, readbacks, snapshot, "operation timed out; outcome is unknown")
    except Exception as exc:
        return RebootResult(ActionStatus.UNKNOWN, timings, readbacks, snapshot, f"operation could not be verified: {type(exc).__name__}")
    finally:
        mark = monotonic()
        try:
            await asyncio.wait_for(handler.disconnect(), timeout=2)
        except Exception:
            pass
        timings["disconnect"] = round(monotonic() - mark, 3)
        timings["total"] = round(monotonic() - started, 3)


def same_snapshot_available(snapshot: Dict[str, Optional[str]]) -> bool:
    """Return whether the pre-action read has a stable identity and firmware."""
    return bool(
        snapshot.get("firmware_version")
        and (snapshot.get("serial_number") or snapshot.get("mac_address"))
    )
