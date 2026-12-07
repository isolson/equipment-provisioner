import asyncio

from pathlib import Path

from scripts import capture_routeros_first_login as capture_script

KNOWN_HOSTS = Path("/nonexistent/known_hosts")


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


def test_first_login_happy_path_writes_only_sanitized_capture(tmp_path, caplog):
    connect, calls = connector_for([
        ["Please enter new password:", "Confirm new password:", "[admin@Router] >",
         "/system resource print\nboard-name: hEX S\nversion: 7.24.5\n[admin@Router] >",
         "/system routerboard print\nmodel: E60iUGS\n[admin@Router] >"],
        ["[admin@Router] >"],
    ])

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker-secret", "new-secret", KNOWN_HOSTS, connect
    ))

    assert passed and "reconnected" in reason
    assert len(calls) == 2
    assert calls[0][1]["password"] == "sticker-secret"
    assert calls[1][1]["password"] == "new-secret"
    assert all(kwargs["known_hosts"] == str(KNOWN_HOSTS) for _, kwargs in calls)
    output = "".join(path.read_text() for path in tmp_path.iterdir())
    assert "sticker-secret" not in output and "new-secret" not in output
    assert "hEX S" in output and "7.24.5" in output
    assert "sticker-secret" not in caplog.text and "new-secret" not in caplog.text


def test_unexpected_prompt_stops_without_recording_raw_text(tmp_path):
    connect, _ = connector_for([["Emergency login token:"]])
    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker", "replacement", KNOWN_HOSTS, connect
    ))
    assert not passed and reason == "unexpected prompt"
    output = "".join(path.read_text() for path in tmp_path.iterdir())
    assert "private-value" not in output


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
        "192.0.2.1", "admin", tmp_path, "secret", "another-secret", KNOWN_HOSTS, timeout_connect
    ))
    assert not passed and reason == "timeout waiting for device"
    assert all("secret" not in path.read_text() for path in tmp_path.iterdir())


def test_dry_run_does_not_connect_or_prompt(tmp_path, monkeypatch, capsys):
    def fail_getpass(_prompt):
        raise AssertionError("dry-run asked for a password")

    monkeypatch.setattr(capture_script.getpass, "getpass", fail_getpass)
    assert capture_script.main(
        ["--out", str(tmp_path), "--known-hosts", str(tmp_path / "known_hosts"), "--dry-run"]
    ) == 0
    assert "DRY-RUN" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_host_key_mismatch_stops_with_clear_reason(tmp_path):
    class HostKeyNotVerifiable(Exception):
        pass

    async def reject_connect(*_args, **_kwargs):
        raise HostKeyNotVerifiable("raw library text")

    passed, reason = asyncio.run(capture_script.capture(
        "192.0.2.1", "admin", tmp_path, "sticker", "replacement", KNOWN_HOSTS, reject_connect
    ))
    assert not passed and reason == "router host key not in known_hosts file"
    assert "raw library text" not in "".join(path.read_text() for path in tmp_path.iterdir())


def test_missing_known_hosts_stops_before_password_prompt(tmp_path, monkeypatch, capsys):
    def fail_getpass(_prompt):
        raise AssertionError("asked for a password without a known_hosts file")

    monkeypatch.setattr(capture_script.getpass, "getpass", fail_getpass)
    assert capture_script.main(
        ["--out", str(tmp_path), "--known-hosts", str(tmp_path / "missing")]
    ) == 1
    assert "known_hosts file not found" in capsys.readouterr().out
