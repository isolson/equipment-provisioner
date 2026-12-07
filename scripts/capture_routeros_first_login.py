#!/usr/bin/env python3
"""Capture the RouterOS first-login password prompt sequence over SSH."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

READ_TIMEOUT = 15.0
DEFAULT_HOST = "192.168.88.1"
DEFAULT_USER = "admin"


class CaptureStopError(Exception):
    """Stop the capture without exposing device or library output."""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--known-hosts", type=Path, required=True,
        help="known_hosts file with the router host key; both SSH connections must match it",
    )
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def _safe_prompt(value: str) -> str:
    """Keep prompt text while masking common device identifiers."""
    value = re.sub(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", "<mac>", value)
    value = re.sub(r"(?i)\b[0-9a-f]{12}\b", "<mac>", value)
    value = re.sub(r"(?i)\bserial(?:-number)?\s*[:=]\s*\S+", "serial: <masked>", value)
    value = re.sub(r"(?i)(\[[^\]]*@)[^\]]+(\]\s*>)", r"\1<identity>\2", value)
    return value.strip()


def _last_prompt_line(value: str) -> str:
    """Return only the final prompt line from a terminal read."""
    clean = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", value)
    return _safe_prompt(clean.replace("\r", "").split("\n")[-1][-200:])


async def _read_until(stream: Any, patterns: tuple[tuple[str, re.Pattern[str]], ...]) -> tuple[str, str]:
    collected = ""
    while True:
        chunk = await asyncio.wait_for(stream.read(256), timeout=READ_TIMEOUT)
        if not chunk:
            raise CaptureStopError("connection closed while waiting for prompt")
        collected += chunk
        lowered = collected.lower()
        for label, pattern in patterns:
            if pattern.search(lowered):
                return collected, label
        if len(collected) > 8192:
            raise CaptureStopError("unexpected prompt")


def _prompt_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    return (
        ("confirm password", re.compile(r"(?:confirm|retype|repeat)\s+(?:the\s+)?new\s+password\s*:?\s*$", re.I)),
        ("new password", re.compile(r"(?:new\s+password|enter\s+new\s+password)\s*:?\s*$", re.I)),
        ("shell prompt", re.compile(r"(?:^|\n)[^\n]{0,120}>\s*$")),
        ("unexpected password prompt", re.compile(r"(?:password|login)\s*:?\s*$", re.I)),
        ("unexpected prompt", re.compile(r"[^\n]{1,160}(?::|>)\s*$")),
    )


async def _read_shell_prompt(stream: Any) -> str:
    collected, label = await _read_until(stream, (("shell prompt", re.compile(r"(?:^|\n)[^\n]{0,120}>\s*$")),))
    if label != "shell prompt":
        raise CaptureStopError("unexpected prompt")
    return collected


def _field(output: str, key: str) -> str | None:
    match = re.search(r"(?im)^\s*" + re.escape(key) + r"\s*:\s*(.*?)\s*$", output)
    return match.group(1) if match else None


async def capture(
    host: str,
    username: str,
    out_dir: Path,
    sticker_password: str,
    new_password: str,
    known_hosts: Path,
    connect: Callable[..., Any] | None = None,
) -> tuple[bool, str]:
    prompts: list[str] = []
    model = firmware = None
    reconnect_ok = False
    try:
        if connect is None:
            import asyncssh

            connect = asyncssh.connect
        connection = await connect(host, username=username, password=sticker_password,
                                   known_hosts=str(known_hosts), connect_timeout=10)
        try:
            proc = await connection.create_process(term_type="xterm", term_size=(120, 40))
            for expected, marker, secret in (
                ("new password", "<input:new-password>", new_password),
                ("confirm password", "<input:new-password>", new_password),
            ):
                chunk, found = await _read_until(proc.stdout, _prompt_patterns())
                if found == "unexpected prompt" or found == "unexpected password prompt":
                    prompts.append("Unexpected prompt: <redacted>")
                else:
                    prompts.append(_last_prompt_line(chunk) + " " + marker)
                if found != expected:
                    raise CaptureStopError("unexpected prompt")
                proc.stdin.write(secret + "\n")
            _ = await _read_shell_prompt(proc.stdout)
            proc.stdin.write("/system resource print\n")
            resource = await _read_shell_prompt(proc.stdout)
            model = _field(resource, "board-name")
            firmware = _field(resource, "version")
            proc.stdin.write("/system routerboard print\n")
            board = await _read_shell_prompt(proc.stdout)
            model = model or _field(board, "model")
        finally:
            connection.close()
            await connection.wait_closed()

        connection = await connect(host, username=username, password=new_password,
                                   known_hosts=str(known_hosts), connect_timeout=10)
        try:
            proc = await connection.create_process(term_type="xterm", term_size=(120, 40))
            _ = await _read_shell_prompt(proc.stdout)
            reconnect_ok = True
        finally:
            connection.close()
            await connection.wait_closed()
        reason = "reconnected; device details captured" if model and firmware else "reconnected; model or firmware missing"
        passed = bool(reconnect_ok and model and firmware)
    except TimeoutError:
        reason, passed = "timeout waiting for device", False
    except CaptureStopError as exc:
        reason, passed = str(exc), False
    except Exception as exc:
        # Do not record library text. Name only a host key mismatch.
        if type(exc).__name__ == "HostKeyNotVerifiable":
            reason, passed = "router host key not in known_hosts file", False
        else:
            reason, passed = "SSH capture failed", False

    stamp = datetime.now(UTC).date().isoformat()
    transcript = "\n".join(prompts) + ("\n" if prompts else "")
    summary = (
        "# MikroTik first login capture\n\n"
        f"Date: {stamp}\n\n"
        "## Observed prompts\n\n"
        + ("\n".join(f"- {prompt}" for prompt in prompts) or "- No password prompt recorded")
        + f"\n\nReconnect: {'success' if reconnect_ok else 'failed'}\n"
        + f"Model: {_safe_prompt(model) if model else 'not captured'}\n"
        + f"Firmware: {_safe_prompt(firmware) if firmware else 'not captured'}\n"
        + f"Capture result: {'success' if passed else 'stopped'} ({reason})\n"
    )
    manifest = (
        "vendor: mikrotik\nmodel: hEX S\nmodel_code: E60iUGS\narchitecture: arm\n"
        f"firmware: {firmware or 'unknown'}\nconfig_role: ROUTER\n"
        "artifact_purpose: hardware-validation\nreusable_template: false\n"
        "canonical_template_status: handler-owned-wired-mode-profile\n"
        "unit: unit-hex-s-a\n"
        f"captured_utc: {stamp}\noperations: [first-login-password-change, ssh-reconnect]\n"
        f"result: {'success' if passed else 'failure'}\nno_config_backup: missing\n"
        "fixture_witness: role\nfixture_format: command-readback\ntransitions: []\n"
    )
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "first-login.transcript.txt").write_text(transcript, encoding="utf-8")
        (out_dir / "capture-summary.md").write_text(summary, encoding="utf-8")
        (out_dir / "manifest.yaml").write_text(manifest, encoding="utf-8")
    except OSError:
        return False, "cannot write capture files"
    return passed, reason


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.dry_run:
        print(f"DRY-RUN: connect to {args.user}@{args.host} with host keys from {args.known_hosts}, change password, reconnect, read model and firmware; write sanitized files to {args.out}")
        return 0
    if not args.known_hosts.is_file():
        print("STOP: known_hosts file not found")
        return 1
    sticker = getpass.getpass("Factory sticker password: ")
    new_password = getpass.getpass("New password: ")
    confirm = getpass.getpass("Confirm new password: ")
    if new_password != confirm:
        print("STOP: new passwords do not match")
        return 1
    passed, reason = asyncio.run(
        capture(args.host, args.user, args.out, sticker, new_password, args.known_hosts)
    )
    print(f"{'PASS' if passed else 'STOP'}: {reason}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
