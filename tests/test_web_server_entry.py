import logging
from types import SimpleNamespace

import pytest

from provisioner.config import Config
from provisioner.web_server import run_standalone, run_web_only


@pytest.mark.asyncio
async def test_transient_config_rejection_stops_integrated_web_startup(
    tmp_path, monkeypatch, caplog
):
    from provisioner import config as config_module

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "data:\n"
        f"  local_path: {tmp_path / 'repo'}\n"
        "provisioning:\n"
        "  transient_credentials_only: true\n"
        "credentials:\n"
        "  mikrotik:\n"
        "    password: marker-only-test-value\n"
    )
    monkeypatch.setattr(
        config_module,
        "DEVICE_SETTINGS_OVERRIDES_PATH",
        tmp_path / "missing-overrides.json",
    )
    monkeypatch.setattr(
        config_module,
        "set_config",
        lambda _config: pytest.fail("invalid config must not become active"),
    )
    caplog.set_level(logging.ERROR, logger="provisioner.web_server")

    with pytest.raises(RuntimeError, match="refusing integrated web startup") as raised:
        await run_standalone(config_path=str(config_path))

    assert "marker-only-test-value" not in str(raised.value)
    assert "marker-only-test-value" not in caplog.text
    assert "Transient credential validation failed" in caplog.text


@pytest.mark.asyncio
async def test_malformed_credentials_cannot_bypass_transient_startup_guard(
    tmp_path, monkeypatch, caplog
):
    from provisioner import config as config_module

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "provisioning:\n"
        '  transient_credentials_only: "yes"\n'
        "credentials: input-marker-only\n"
    )
    monkeypatch.setattr(
        config_module,
        "DEVICE_SETTINGS_OVERRIDES_PATH",
        tmp_path / "missing-overrides.json",
    )
    monkeypatch.setattr(
        config_module,
        "set_config",
        lambda _config: pytest.fail("invalid config must not become active"),
    )
    caplog.set_level(logging.ERROR, logger="provisioner.web_server")

    with pytest.raises(RuntimeError, match="refusing integrated web startup") as raised:
        await run_standalone(config_path=str(config_path))

    assert "input-marker-only" not in str(raised.value)
    assert "input-marker-only" not in caplog.text
    assert "Transient credential validation failed" in caplog.text


@pytest.mark.asyncio
async def test_transient_provisioner_setup_failure_stops_web_fallback(
    tmp_path, monkeypatch, caplog
):
    from provisioner import config as config_module
    from provisioner import db, display, main
    from provisioner.web import app as web_app

    config = Config()
    config.provisioning.transient_credentials_only = True
    config.data.local_path = str(tmp_path / "repo")
    monkeypatch.setattr(config_module, "load_config", lambda _path: config)
    monkeypatch.setattr(config_module, "set_config", lambda _config: None)
    monkeypatch.setattr(db, "init_db", _async_noop)
    monkeypatch.setattr(display, "init_display", lambda **_kwargs: None)
    monkeypatch.setattr(
        web_app,
        "create_app",
        lambda **_kwargs: pytest.fail("failed field-kit setup must not start the web API"),
    )

    class FailedProvisioner:
        def __init__(self, _config):
            pass

        async def setup(self):
            raise RuntimeError("marker-only-test-value")

    monkeypatch.setattr(main, "Provisioner", FailedProvisioner)
    caplog.set_level(logging.ERROR, logger="provisioner.web_server")

    with pytest.raises(RuntimeError, match="refusing integrated web startup") as raised:
        await run_standalone(config_path="field-kit.yaml")

    assert "marker-only-test-value" not in str(raised.value)
    assert "marker-only-test-value" not in caplog.text
    assert "Transient-only provisioner setup failed" in caplog.text


@pytest.mark.asyncio
async def test_normal_provisioner_setup_failure_keeps_web_only_fallback(tmp_path, monkeypatch):
    import sys

    from provisioner import config as config_module
    from provisioner import db, display, main
    from provisioner.web import app as web_app
    from provisioner.web import websocket

    config = Config()
    config.data.local_path = str(tmp_path / "repo")
    monkeypatch.setattr(config_module, "load_config", lambda _path: config)
    monkeypatch.setattr(config_module, "set_config", lambda _config: None)
    monkeypatch.setattr(db, "init_db", _async_noop)
    monkeypatch.setattr(display, "init_display", lambda **_kwargs: None)
    monkeypatch.setattr(display, "cleanup_display", lambda: None)
    monkeypatch.setattr(websocket.manager, "stop_status_broadcast", lambda: None)
    observed = {}
    def create_app(**kwargs):
        observed["provisioner"] = kwargs["provisioner"]
        return object()

    monkeypatch.setattr(web_app, "create_app", create_app)

    class FailedProvisioner:
        def __init__(self, _config):
            pass

        async def setup(self):
            raise RuntimeError("normal setup failure")

    monkeypatch.setattr(main, "Provisioner", FailedProvisioner)

    class Server:
        def __init__(self, _config):
            pass

        async def serve(self):
            return None

    monkeypatch.setitem(
        sys.modules,
        "uvicorn",
        SimpleNamespace(Config=lambda *_args, **_kwargs: object(), Server=Server),
    )

    await run_standalone(config_path="bench.yaml")

    assert observed["provisioner"] is None


@pytest.mark.asyncio
async def test_web_only_entry_point_still_starts_without_config(monkeypatch):
    import sys

    from provisioner.web import app as web_app

    observed = {}
    def create_app(**kwargs):
        observed["provisioner"] = kwargs["provisioner"]
        return object()

    monkeypatch.setattr(web_app, "create_app", create_app)

    class Server:
        def __init__(self, _config):
            pass

        async def serve(self):
            return None

    monkeypatch.setitem(
        sys.modules,
        "uvicorn",
        SimpleNamespace(Config=lambda *_args, **_kwargs: object(), Server=Server),
    )

    await run_web_only(host="127.0.0.1", port=8081)

    assert observed["provisioner"] is None


async def _async_noop(*_args, **_kwargs):
    return None
