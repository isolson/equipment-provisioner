#!/usr/bin/env python3
"""Capture the RouterOS first-login password prompt sequence over SSH."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

READ_TIMEOUT = 15.0
DEFAULT_HOST = "192.168.88.1"
DEFAULT_USER = "admin"
DEFAULT_UNIT = "unit-hex-s-a"


class CaptureStopError(Exception):
    """Stop the capture without exposing device or library output."""


class AuthRecorder:
    """Answer only known MikroTik password challenges."""

    def __init__(self, sticker_password: str, new_password: str) -> None:
        self.sticker_password = sticker_password
        self.new_password = new_password
        self.prompts: list[str] = []
        self.password_change_seen = False
        self.unexpected = False

    def kbdint_auth_requested(self) -> str:
        return ""

    def kbdint_challenge_received(self, name: str, instructions: str,
                                  lang: str, prompts: Sequence[tuple[str, bool]]) -> list[str] | None:
        del name, instructions, lang
        answers: list[str] = []
        for prompt, _echo in prompts:
            answer = _password_for_prompt(prompt, self.sticker_password, self.new_password)
            if answer is None:
                self.prompts.append(_last_prompt_line(prompt))
                self.unexpected = True
                return None
            self.prompts.append(_last_prompt_line(prompt) + f" <input:{answer[1]}>")
            answers.append(answer[0])
        return answers

    def password_change_requested(self, prompt: str, lang: str) -> tuple[str, str]:
        del lang
        self.password_change_seen = True
        self.prompts.append(
            _last_prompt_line(prompt) + " <input:sticker-password> <input:new-password>"
        )
        return self.sticker_password, self.new_password


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--unit", default=DEFAULT_UNIT)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def _safe_prompt(value: str) -> str:
    """Mask device identifiers while retaining the observed prompt text."""
    value = re.sub(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", "<mac>", value)
    value = re.sub(r"(?i)\b[0-9a-f]{12}\b", "<mac>", value)
    value = re.sub(r"(?i)\bserial(?:-number)?\s*[:=]\s*[^\s?]+", "serial: <masked>", value)
    value = re.sub(r"(?i)(\[[^\]]*@)[^\]]+(\]\s*>)", r"\1<identity>\2", value)
    return value.strip()


def _last_prompt_line(value: str) -> str:
    """Return only the final sanitized prompt line from a terminal read."""
    clean = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", value)
    return _safe_prompt(clean.replace("\r", "").split("\n")[-1][-200:])


def _password_for_prompt(prompt: str, sticker: str, new: str) -> tuple[str, str] | None:
    lowered = prompt.lower()
    if any(word in lowered for word in ("new", "confirm", "repeat", "retype")):
        return (new, "new-password") if "password" in lowered else None
    if any(word in lowered for word in ("current", "old", "existing", "sticker")):
        return (sticker, "sticker-password") if "password" in lowered else None
    if re.search(r"\bpassword\s*[:?]?\s*$", lowered):
        return sticker, "sticker-password"
    return None


def _prompt_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    return (
        ("confirm password", re.compile(r"(?:confirm|retype|repeat)\s+(?:the\s+)?new\s+password\s*:?[ \t]*$", re.I)),
        ("new password", re.compile(r"(?:new\s+password|enter\s+new\s+password)\s*:?[ \t]*$", re.I)),
        ("license", re.compile(r"(?:license.*\[y/n\]|\[y/n\].*license|(?:show|display|see).*license)", re.I)),
        ("shell prompt", re.compile(r"(?:^|\n)[^\n]{0,120}>\s*$")),
        ("unexpected", re.compile(r"[^\n]{1,200}(?::|\?|\[[yn]/[yn]\])\s*$", re.I)),
    )


async def _read_until(stream: Any, patterns: tuple[tuple[str, re.Pattern[str]], ...]) -> tuple[str, str]:
    collected = ""
    while True:
        chunk = await asyncio.wait_for(stream.read(256), timeout=READ_TIMEOUT)
        if not chunk:
            raise CaptureStopError("connection closed while waiting for prompt")
        collected += chunk
        for label, pattern in patterns:
            if pattern.search(collected):
                return collected, label
        if len(collected) > 8192:
            raise CaptureStopError("unexpected prompt")


async def _read_shell_prompt(stream: Any) -> str:
    collected, _label = await _read_until(
        stream, (("shell prompt", re.compile(r"(?:^|\n)[^\n]{0,120}>\s*$")),)
    )
    return collected


def _field(output: str, key: str) -> str | None:
    match = re.search(r"(?im)^\s*" + re.escape(key) + r"\s*:\s*(.*?)\s*$", output)
    return match.group(1) if match else None


def _yaml_string(value: str | None) -> str:
    escaped = (value or "unknown").replace("'", "''").replace("\n", " ")
    return f"'{escaped}'"


async def _authenticate(
    connect: Callable[..., Any], host: str, username: str,
    sticker_password: str, new_password: str, asyncssh: Any,
    known_hosts: Path, tried: list[str], results: list[str],
    auth_prompts: list[str], phase: str,
) -> tuple[Any | None, str]:
    for method in ("password", "keyboard-interactive"):
        tried.append(method)

        class Client(AuthRecorder, asyncssh.SSHClient):
            def __init__(self) -> None:
                asyncssh.SSHClient.__init__(self)
                AuthRecorder.__init__(self, sticker_password, new_password)

        recorder = Client()
        options: dict[str, Any] = {
            "username": username,
            "known_hosts": str(known_hosts),
            "client_keys": None,
            "agent_path": None,
            "connect_timeout": 10,
            "client_factory": lambda: recorder,
            "password_auth": method == "password",
            "kbdint_auth": method == "keyboard-interactive",
        }
        if method == "password":
            options["password"] = sticker_password
        try:
            connection = await connect(host, **options)
        except asyncssh.PasswordChangeRequired:
            auth_prompts.extend(recorder.prompts)
            results.append(f"{phase} {method}: password-change requested")
            return None, "password-change requested"
        except asyncssh.PermissionDenied:
            auth_prompts.extend(recorder.prompts)
            if recorder.unexpected:
                results.append(f"{phase} {method}: unexpected prompt")
                return None, "unexpected keyboard-interactive prompt"
            result = "rejected"
            if recorder.password_change_seen:
                result = "password-change requested, then rejected"
            results.append(f"{phase} {method}: {result}")
            if method == "keyboard-interactive":
                return None, result
            continue
        except asyncssh.HostKeyNotVerifiable:
            auth_prompts.extend(recorder.prompts)
            results.append(f"{phase} {method}: host key rejected")
            return None, "router host key not in known_hosts file"
        except Exception:
            auth_prompts.extend(recorder.prompts)
            results.append(f"{phase} {method}: connection failed")
            return None, "connection failed"
        auth_prompts.extend(recorder.prompts)
        if recorder.unexpected:
            connection.close()
            await connection.wait_closed()
            results.append(f"{phase} {method}: unexpected prompt")
            return None, "unexpected keyboard-interactive prompt"
        result = "accepted"
        if recorder.password_change_seen:
            result = "password-change requested, accepted"
        results.append(f"{phase} {method}: {result}")
        return connection, result
    results.append(f"{phase}: no supported auth method accepted")
    return None, "rejected"


async def capture(
    host: str,
    username: str,
    out_dir: Path,
    sticker_password: str,
    new_password: str,
    connect: Callable[..., Any] | None = None,
    auth_methods: Callable[..., Any] | None = None,
    unit: str = DEFAULT_UNIT,
    known_hosts: Path | None = None,
) -> tuple[bool, str]:
    import asyncssh

    using_real_connect = connect is None
    if using_real_connect and (known_hosts is None or not known_hosts.is_file()):
        connect = None
    if connect is None:
        connect = asyncssh.connect
    if auth_methods is None:
        if using_real_connect:
            options = asyncssh.SSHClientConnectionOptions(
                known_hosts=str(known_hosts), client_keys=None, agent_path=None,
                connect_timeout=10,
            )

            async def get_offered_methods() -> Sequence[str]:
                return await asyncssh.get_server_auth_methods(
                    host, username=username, options=options
                )

            auth_methods = get_offered_methods
        else:

            async def get_mock_offered_methods() -> Sequence[str]:
                return ["password", "keyboard-interactive"]

            auth_methods = get_mock_offered_methods

    prompts: list[str] = []
    methods_offered: list[str] = []
    methods_tried: list[str] = []
    auth_results: list[str] = []
    model = firmware = routerboard_model = None
    reconnect_ok = False
    try:
        if using_real_connect and (known_hosts is None or not known_hosts.is_file()):
            raise CaptureStopError("known_hosts file not found")
        try:
            methods_offered = list(await auth_methods())
        except Exception:
            methods_offered = []
        connection, result = await _authenticate(
            connect, host, username, sticker_password, new_password, asyncssh,
            known_hosts or Path("known_hosts"), methods_tried, auth_results,
            prompts, "initial",
        )
        if connection is None:
            reason = result if result.startswith("router host key") else "authentication " + result
            passed = False
        else:
            try:
                proc = await connection.create_process(term_type="xterm", term_size=(120, 40))
                while True:
                    chunk, found = await _read_until(proc.stdout, _prompt_patterns())
                    prompt = _last_prompt_line(chunk)
                    if found == "license":
                        prompts.append(prompt + " <input:n>")
                        proc.stdin.write("n\n")
                    elif found in ("new password", "confirm password"):
                        prompts.append(prompt + " <input:new-password>")
                        proc.stdin.write(new_password + "\n")
                    elif found == "shell prompt":
                        prompts.append(prompt)
                        break
                    else:
                        prompts.append(prompt)
                        raise CaptureStopError("unexpected prompt")
                proc.stdin.write("/system resource print\n")
                resource = await _read_shell_prompt(proc.stdout)
                model = _field(resource, "board-name")
                firmware = _field(resource, "version")
                proc.stdin.write("/system routerboard print\n")
                board = await _read_shell_prompt(proc.stdout)
                routerboard_model = _field(board, "model")
                model = model or routerboard_model
            finally:
                connection.close()
                await connection.wait_closed()

            connection, reconnect_result = await _authenticate(
                connect, host, username, new_password, new_password, asyncssh,
                known_hosts or Path("known_hosts"), methods_tried, auth_results,
                prompts, "reconnect",
            )
            if connection is not None:
                connection.close()
                await connection.wait_closed()
                reconnect_ok = True
            reason = "reconnected; device details captured" if reconnect_ok and model and firmware else "reconnect or device details missing"
            passed = bool(reconnect_ok and model and firmware)
    except TimeoutError:
        reason, passed = "timeout waiting for device", False
    except CaptureStopError as exc:
        reason, passed = str(exc), False
    except Exception:
        reason, passed = "SSH capture failed", False

    stamp = datetime.now(UTC).date().isoformat()
    transcript = "\n".join(prompts) + ("\n" if prompts else "")
    summary = (
        "# MikroTik first login capture\n\n"
        f"Date: {stamp}\n\n"
        "## Authentication\n\n"
        f"Methods offered: {', '.join(methods_offered) if methods_offered else 'unknown'}\n\n"
        f"Methods tried: {', '.join(methods_tried) if methods_tried else 'none'}\n\n"
        f"Results: {', '.join(auth_results) if auth_results else 'none'}\n\n"
        "## Observed prompts\n\n"
        + ("\n".join(f"- {prompt}" for prompt in prompts) or "- No prompt recorded")
        + f"\n\nReconnect: {'success' if reconnect_ok else 'failed'}\n"
        + f"Model: {_safe_prompt(model) if model else 'unknown'}\n"
        + f"RouterBOARD model: {_safe_prompt(routerboard_model) if routerboard_model else 'unknown'}\n"
        + f"Firmware: {_safe_prompt(firmware) if firmware else 'unknown'}\n"
        + f"Capture result: {'success' if passed else 'stopped'} ({reason})\n"
    )
    unit_label = re.sub(r"[^A-Za-z0-9._-]", "_", unit)
    manifest = (
        "vendor: mikrotik\n"
        f"model: {_yaml_string(model)}\n"
        f"model_code: {_yaml_string(routerboard_model)}\n"
        "architecture: unknown\n"
        f"firmware: {_yaml_string(firmware)}\nconfig_role: unknown\n"
        "artifact_purpose: hardware-validation\nreusable_template: false\n"
        "canonical_template_status: unknown\n"
        f"unit: {unit_label}\n"
        f"captured_utc: {stamp}\noperations: [first-login-password-change]\n"
        f"result: {'success' if passed else 'failure'}\nno_config_backup: missing\n"
        "transitions: []\n"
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
        print(f"DRY-RUN: connect to {args.user}@{args.host}, change password, reconnect, read model and firmware; write sanitized files to {args.out}")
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
    passed, reason = asyncio.run(capture(
        args.host, args.user, args.out, sticker, new_password,
        unit=args.unit, known_hosts=args.known_hosts,
    ))
    print(f"{'PASS' if passed else 'STOP'}: {reason}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
