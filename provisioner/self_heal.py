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
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result["status"] = self.status.value
        return result


async def reboot_and_verify(handler, timeout: int = 180, dry_run: bool = False) -> RebootResult:
    """Reboot once and verify matching firmware read-backs within timeout.

    A timeout while waiting or reading is ``unknown`` because the reboot may
    have completed after this caller stopped waiting. Dry-run checks login and
    reachability, then compares the same two firmware read-backs without reboot.
    """
    started = monotonic()
    deadline = started + timeout
    timings: Dict[str, float] = {}
    readbacks: Dict[str, Optional[str]] = {"device_info_firmware": None, "firmware_version": None}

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
            return RebootResult(ActionStatus.FAILED, timings, readbacks, "login or connection failed")

        if not dry_run:
            if not await timed("reboot", handler.reboot(), timeout):
                return RebootResult(ActionStatus.FAILED, timings, readbacks, "reboot command failed")
            if not await timed("wait_for_reboot", handler.wait_for_reboot(timeout=max(1, int(deadline - monotonic()))), timeout):
                return RebootResult(ActionStatus.FAILED, timings, readbacks, "radio did not return before timeout")

        info = await timed("read_info", handler.get_info(), timeout)
        readbacks["device_info_firmware"] = info.firmware_version
        readbacks["firmware_version"] = await timed("read_firmware", handler.get_firmware_version(), timeout)
        if not readbacks["device_info_firmware"] or not readbacks["firmware_version"]:
            return RebootResult(ActionStatus.UNKNOWN, timings, readbacks, "firmware read-back is unavailable")
        if readbacks["device_info_firmware"] != readbacks["firmware_version"]:
            return RebootResult(ActionStatus.FAILED, timings, readbacks, "firmware read-backs differ")
        return RebootResult(ActionStatus.VERIFIED, timings, readbacks)
    except asyncio.TimeoutError:
        return RebootResult(ActionStatus.UNKNOWN, timings, readbacks, "operation timed out; outcome is unknown")
    except Exception as exc:
        return RebootResult(ActionStatus.UNKNOWN, timings, readbacks, f"operation could not be verified: {type(exc).__name__}")
    finally:
        mark = monotonic()
        try:
            await asyncio.wait_for(handler.disconnect(), timeout=2)
        except Exception:
            pass
        timings["disconnect"] = round(monotonic() - mark, 3)
        timings["total"] = round(monotonic() - started, 3)
