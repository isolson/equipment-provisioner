import asyncio

import asyncssh

from scripts import capture_routeros_first_login as capture_script


class FakeStream:
    def __init__(self, chunks):
        self.chunks = iter(chunks)

    async def read(self, _size):
        try:
            return next(self.chunks)
        except StopIteration:
            return ""


class FakeInput:
    def __init__(self):
        self.values = []

    def write(self, value):
        self.values.append(value)


class FakeProcess:
    def __init__(self, chunks):
        self.stdout = FakeStream(chunks)
        self.stdin = FakeInput()


class FakeConnection:
    def __init__(self, chunks):
        self.proc = FakeProcess(chunks)

    async def create_process(self, **_kwargs):
        return self.proc

    def close(self):
        pass

    async def wait_closed(self):
        pass


def connector_for(sessions):
    calls = []

    async def connect(host, **kwargs):
        calls.append((host, kwargs))
        return FakeConnection(sessions.pop(0))

    return connect, calls


async def offered_methods():
    return ["password", "keyboard-interactive"]


def test_kbdint_only_answers_password_requests():
    assert capture_script._password_for_prompt("Password:", "old", "new") == (
        "old", "sticker-password"
    )
    assert capture_script._password_for_prompt("Password policy changed?", "old", "new") is None


def test_first_login_happy_path_writes_only_sanitized_capture(tmp_path, caplog):
    connect, calls = connector_for([
        ["Please enter new password:", "Confirm new password:", "[admin@Router] >",
         "/system resource print\nboard-name: hEX S\nversion: 7.24.5\n[admin@Router] >",
         "/system routerboard print\nmodel: E60iUGS\n[admin@Router] >"],
        ["[admin@Router] >"],
    ])

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker-secret", "new-secret", connect
    ))

    assert passed and "reconnected" in reason
    assert len(calls) == 2
    assert calls[0][1]["password"] == "sticker-secret"
    assert calls[1][1]["password"] == "new-secret"
    output = "".join(path.read_text() for path in tmp_path.iterdir())
    assert "sticker-secret" not in output and "new-secret" not in output
    assert "hEX S" in output and "7.24.5" in output
    assert "sticker-secret" not in caplog.text and "new-secret" not in caplog.text


def test_unexpected_prompt_stops_without_recording_raw_text(tmp_path):
    connect, _ = connector_for([["Unknown serial: ABC123?"]])
    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker", "replacement", connect
    ))
    assert not passed and reason == "unexpected prompt"
    output = "".join(path.read_text() for path in tmp_path.iterdir())
    assert "Unknown serial: <masked>?" in output
    assert "ABC123" not in output


def test_timeout_stops_with_safe_files(tmp_path):
    async def timeout_read(_self, _size):
        raise TimeoutError()

    class TimeoutStream:
        read = timeout_read

    class TimeoutProcess:
        stdout = TimeoutStream()
        stdin = FakeInput()

    class TimeoutConnection(FakeConnection):
        async def create_process(self, **_kwargs):
            return TimeoutProcess()

    async def timeout_connect(*_args, **_kwargs):
        return TimeoutConnection([])

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "secret", "another-secret", timeout_connect
    ))
    assert not passed and reason == "timeout waiting for device"
    assert all("secret" not in path.read_text() for path in tmp_path.iterdir())


def test_dry_run_does_not_connect_or_prompt(tmp_path, monkeypatch, capsys):
    def fail_getpass(_prompt):
        raise AssertionError("dry-run asked for a password")

    monkeypatch.setattr(capture_script.getpass, "getpass", fail_getpass)
    assert capture_script.main([
        "--out", str(tmp_path), "--known-hosts", str(tmp_path / "known_hosts"), "--dry-run"
    ]) == 0
    assert "DRY-RUN" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_password_auth_rejection_writes_auth_result(tmp_path):
    async def reject(_host, **_kwargs):
        raise asyncssh.PermissionDenied("private server detail")

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker-secret", "new-secret",
        reject, offered_methods, unit="unit-test",
    ))
    summary = (tmp_path / "capture-summary.md").read_text()
    files = "".join(path.read_text() for path in tmp_path.iterdir())
    assert not passed and "rejected" in reason
    assert "Methods offered: password, keyboard-interactive" in summary
    assert "initial password: rejected" in summary
    assert "initial keyboard-interactive: rejected" in summary
    assert "private server detail" not in files
    assert "sticker-secret" not in files and "new-secret" not in files


def test_kbdint_password_change_and_license_prompt(tmp_path):
    calls = []
    connections = []

    # Keep the challenge limited to password prompts in the successful flow.
    async def successful_connect(_host, **kwargs):
        calls.append(kwargs)
        if kwargs["password_auth"]:
            if len(calls) == 1:
                raise asyncssh.PermissionDenied("auth rejected")
            return FakeConnection(["[admin@Router] >"])
        client = kwargs["client_factory"]()
        answers = client.kbdint_challenge_received("", "", "", [
            ("Current password:", False), ("New password:", False),
            ("Confirm new password:", False),
        ])
        assert answers == ["sticker-secret", "new-secret", "new-secret"]
        connection = FakeConnection([
            "Do you want to show the software license? [Y/n]",
            "[admin@Router] >",
            "/system resource print\nboard-name: hEX S\nversion: 7.24.5\n[admin@Router] >",
            "/system routerboard print\nmodel: E60iUGS\n[admin@Router] >",
        ])
        connections.append(connection)
        return connection

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker-secret", "new-secret",
        successful_connect, offered_methods, unit="unit-test",
    ))
    files = "".join(path.read_text() for path in tmp_path.iterdir())
    summary = (tmp_path / "capture-summary.md").read_text()
    assert passed and "reconnected" in reason
    assert "Do you want to show the software license? [Y/n]" in files
    assert "current password" in files.lower() and "confirm new password" in files.lower()
    assert "sticker-secret" not in files and "new-secret" not in files
    assert "unit: unit-test" in (tmp_path / "manifest.yaml").read_text()
    assert "keyboard-interactive" in summary
    assert "initial password: rejected" in summary
    assert "initial keyboard-interactive: accepted" in summary
    assert connections[0].proc.stdin.values[0] == "n\n"
    assert "<input:n>" in files


def test_host_key_mismatch_stops_with_clear_reason(tmp_path):
    async def reject_connect(*_args, **_kwargs):
        raise asyncssh.HostKeyNotVerifiable("raw library text")

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker", "replacement", reject_connect,
        offered_methods, known_hosts=tmp_path / "known_hosts",
    ))
    output = "".join(path.read_text() for path in tmp_path.iterdir())
    assert not passed and reason == "router host key not in known_hosts file"
    assert "raw library text" not in output


def test_missing_known_hosts_stops_before_password_prompt(tmp_path, monkeypatch, capsys):
    def fail_getpass(_prompt):
        raise AssertionError("asked for a password without a known_hosts file")

    monkeypatch.setattr(capture_script.getpass, "getpass", fail_getpass)
    assert capture_script.main([
        "--out", str(tmp_path), "--known-hosts", str(tmp_path / "missing")
    ]) == 1
    assert "known_hosts file not found" in capsys.readouterr().out
