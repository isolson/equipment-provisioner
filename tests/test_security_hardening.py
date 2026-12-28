"""Security regression tests for web, setup bundle, firmware, and script hardening."""

import hashlib
import io
import json
import os
import socket
import stat
import subprocess
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from provisioner.config import Config
from provisioner.firmware import FirmwareManager
from provisioner.firmware_checker import FirmwareChecker
from provisioner.firmware_sources.base import RemoteFirmwareInfo
from provisioner.host_config import set_credential_values
from provisioner.main import Provisioner
from provisioner.setup_tools import import_setup_bundle, write_setup_bundle
from provisioner.web.app import create_app


ROOT = Path(__file__).resolve().parents[1]


def _make_client(tmp_path: Path, *, api_token: str = "", webhook_token: str = "", allow_loopback: bool = True):
    data_path = tmp_path / "repo"
    data_path.mkdir(parents=True, exist_ok=True)
    config = Config()
    config.data.local_path = str(data_path)
    config.web.api_token = api_token
    config.web.webhook_token = webhook_token
    config.web.allow_loopback_without_token = allow_loopback

    class FakePortManager:
        num_ports = 6
        port_states = {}

        def get_port_status(self):
            return {}

        async def handle_switch_port_event(self, switch_port, link_up, speed=None):
            return True

    provisioner = SimpleNamespace(
        config=config,
        port_manager=FakePortManager(),
        _running=True,
    )
    app = create_app(provisioner=provisioner)
    return TestClient(app), config, data_path


# ---------------------------------------------------------------------------
# Archive extraction hardening (Zip/Tar Slip, symlinks, file permissions)
# ---------------------------------------------------------------------------

def test_import_setup_bundle_rejects_absolute_zip_member(tmp_path):
    outside = tmp_path / "outside.txt"
    bundle = tmp_path / "absolute.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr(str(outside), "escaped")

    with pytest.raises(ValueError, match="Unsafe absolute path"):
        import_setup_bundle(bundle, bundle.name, data_path=tmp_path / "repo")

    assert not outside.exists()


def test_import_setup_bundle_rejects_absolute_tar_member(tmp_path):
    outside = tmp_path / "outside-tar.txt"
    bundle = tmp_path / "absolute.tar"
    with tarfile.open(bundle, "w") as archive:
        payload = b"escaped"
        info = tarfile.TarInfo(name=str(outside))
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))

    with pytest.raises(ValueError, match="Unsafe absolute path"):
        import_setup_bundle(bundle, bundle.name, data_path=tmp_path / "repo")

    assert not outside.exists()


def test_import_setup_bundle_rejects_tar_symlink(tmp_path):
    bundle = tmp_path / "symlink.tar"
    with tarfile.open(bundle, "w") as archive:
        info = tarfile.TarInfo(name="configs/templates/cambium/link.json")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)

    with pytest.raises(ValueError, match="Links are not permitted"):
        import_setup_bundle(bundle, bundle.name, data_path=tmp_path / "repo")


def test_import_setup_bundle_sets_restrictive_permissions_on_secrets(tmp_path):
    bundle = tmp_path / "valid.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("credentials.json", json.dumps({"cambium": []}))
        archive.writestr("settings/provisioner.env", "CAMBIUM_PASSWORD=test\n")

    data_path = tmp_path / "repo"
    config_path = tmp_path / "etc" / "config.yaml"
    env_path = tmp_path / "etc" / "provisioner.env"

    import_setup_bundle(
        bundle,
        bundle.name,
        data_path=data_path,
        config_path=config_path,
        env_path=env_path,
        apply_system_files=True,
    )

    assert stat.S_IMODE((data_path / "credentials.json").stat().st_mode) == 0o600
    assert stat.S_IMODE(env_path.stat().st_mode) == 0o600


def test_write_setup_bundle_excludes_credentials_by_default(tmp_path):
    data_path = tmp_path / "repo"
    (data_path / "configs" / "templates" / "cambium").mkdir(parents=True)
    (data_path / "configs" / "templates" / "cambium" / "default.json").write_text("{}")
    (data_path / "credentials.json").write_text('{"cambium": []}')

    bundle = tmp_path / "out.zip"
    write_setup_bundle(bundle, data_path=data_path)

    with zipfile.ZipFile(bundle) as archive:
        names = set(archive.namelist())
        assert "configs/templates/cambium/default.json" in names
        assert "credentials.json" not in names


# ---------------------------------------------------------------------------
# Web security headers, CSRF/Origin checks, WebSocket Origin, optional tokens
# ---------------------------------------------------------------------------

def test_http_responses_include_security_headers(tmp_path):
    client, _config, _data_path = _make_client(tmp_path)
    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_cross_origin_mutating_request_is_blocked(tmp_path):
    client, _config, _data_path = _make_client(tmp_path)

    resp_origin = client.post(
        "/api/setup/templates/seed",
        json={"overwrite": False},
        headers={"Origin": "https://untrusted.example"},
    )
    assert resp_origin.status_code == 403

    resp_fetch_site = client.post(
        "/api/setup/templates/seed",
        json={"overwrite": False},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert resp_fetch_site.status_code == 403


def test_websocket_rejects_cross_origin_and_unauthorized_connections(tmp_path):
    client, _config, _data_path = _make_client(tmp_path, api_token="test-token-value")

    with pytest.raises(WebSocketDisconnect) as exc_origin:
        with client.websocket_connect(
            "/ws/status",
            headers={"Origin": "https://untrusted.example"},
        ):
            pass
    assert exc_origin.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_auth:
        with client.websocket_connect("/ws/status"):
            pass
    assert exc_auth.value.code == 1008

    with client.websocket_connect(
        "/ws/status",
        headers={"Authorization": "Bearer test-token-value"},
    ) as ws:
        msg = ws.receive_json()
        assert msg["type"] == "initial_status"


def test_optional_api_and_webhook_token_enforcement(tmp_path):
    client, _config, _data_path = _make_client(
        tmp_path,
        api_token="secret-api-token",
        webhook_token="secret-webhook-token",
    )

    for page in ("/", "/setup", "/firmware", "/files", "/network-modes"):
        assert client.get(page).status_code == 200

    # Health check stays public for systemd/health monitoring.
    assert client.get("/health").status_code == 200

    # Unauthenticated API call fails when token is configured.
    assert client.get("/api/test").status_code == 401
    assert client.get("/api/test", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/api/test", headers={"Authorization": "Bearer secret-api-token"}).status_code == 200
    assert client.get("/api/test", headers={"X-API-Key": "secret-api-token"}).status_code == 200

    # Switch webhook honors dedicated X-Webhook-Token.
    payload = {"port": "ether1", "link_up": True}
    assert client.post("/api/switch/port-event", json=payload).status_code == 401
    assert (
        client.post(
            "/api/switch/port-event",
            json=payload,
            headers={"X-Webhook-Token": "secret-webhook-token"},
        ).status_code
        == 200
    )


# ---------------------------------------------------------------------------
# SSRF protection, switch input validation, YAML secret protection, perms
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_url",
    [
        "http://example.com/fw.bin",
        "file:///etc/passwd",
        "https://127.0.0.1/fw.bin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/fw.bin",
        "https://[::1]/fw.bin",
        "https://127.1/fw.bin",
        "https://user:pass@example.com/fw.bin",
    ],
)
def test_firmware_url_rejects_unsafe_schemes_and_private_hosts(tmp_path, bad_url):
    client, _config, _data_path = _make_client(tmp_path)
    response = client.post(
        "/api/firmware/url",
        json={"device_type": "cambium", "url": bad_url},
    )
    assert response.status_code == 400


def test_firmware_connector_rejects_mixed_dns_answers(tmp_path, monkeypatch):
    client, _, _ = _make_client(tmp_path)

    def resolve(host, port, *args, **kwargs):
        assert host == "firmware.example"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))
            for ip in ("8.8.8.8", "169.254.169.254")
        ]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    response = client.post(
        "/api/firmware/url",
        json={"device_type": "cambium", "url": "https://firmware.example/fw.bin"},
    )
    assert response.status_code == 400
    assert "non-public address" in response.json()["detail"]


def test_switch_configure_rejects_non_ipv4_and_invalid_username(tmp_path):
    client, _config, _data_path = _make_client(tmp_path)

    bad_ip = client.post(
        "/api/setup/switch/configure",
        json={"ip": "-oProxyCommand=id", "username": "admin", "password": ""},
    )
    assert bad_ip.status_code == 400

    bad_user = client.post(
        "/api/setup/switch/configure",
        json={"ip": "192.168.88.1", "username": "admin;id", "password": ""},
    )
    assert bad_user.status_code == 400


def test_legacy_config_endpoint_blocks_yaml_secrets(tmp_path):
    client, _config, data_path = _make_client(tmp_path)
    secret_yaml = data_path / "configs" / "templates" / "mikrotik" / "secret.yaml"
    secret_yaml.parent.mkdir(parents=True, exist_ok=True)
    secret_yaml.write_text("admin_password: topsecret\n")

    response = client.get("/api/configs/template/mikrotik/secret.yaml")
    assert response.status_code == 403


def test_credentials_and_host_config_written_with_0600_mode(tmp_path):
    client, _config, data_path = _make_client(tmp_path)
    response = client.post(
        "/api/default-credentials/cambium",
        json={"username": "admin", "password": "secret"},
    )
    assert response.status_code == 200
    assert stat.S_IMODE((data_path / "credentials.json").stat().st_mode) == 0o600

    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("credentials:\n  cambium:\n    username: admin\n")
    set_credential_values(cfg_path, "cambium", {"password": "updated"})
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# Firmware checksum verification & FirmwareChecker filename validation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_provision_aborts_on_firmware_checksum_mismatch(tmp_path, monkeypatch):
    fw_dir = tmp_path / "firmware" / "cambium"
    fw_dir.mkdir(parents=True)
    fw_file = fw_dir / "epmp-5.11.1.img"
    fw_file.write_bytes(b"corrupted-firmware-bytes")
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "firmware:\n"
        "  cambium:\n"
        "    default:\n"
        "      version: '5.11.1'\n"
        "      file: 'epmp-5.11.1.img'\n"
        "      sha256: '0000000000000000000000000000000000000000000000000000000000000000'\n"
    )

    config = Config()
    config.data.local_path = str(tmp_path)
    prov = Provisioner(config)
    prov.firmware_manager = FirmwareManager(str(tmp_path / "firmware"), str(manifest))
    prov.port_manager = SimpleNamespace(
        ports={1: SimpleNamespace(vlan_interface="eth0.1991")},
        get_interface_for_port=lambda p: "eth0.1991",
        _get_single_port_status=lambda p: {},
        reset_checklist=lambda p: None,
        update_port_device_info=lambda *a, **kw: None,
        set_needs_credentials=lambda *a, **kw: None,
        set_result_reason=lambda *a, **kw: None,
    )
    prov.handler_manager = SimpleNamespace(
        provision_device=AsyncMock(),
        handler_class_for=lambda dt: None,
    )

    fake_db = SimpleNamespace(
        create_job=AsyncMock(return_value=1),
        update_job=AsyncMock(),
    )
    fake_store = SimpleNamespace(
        get_template_for_device=lambda *a, **kw: None,
        get_config_template=lambda *a, **kw: None,
        templates_path=tmp_path / "configs" / "templates",
        local_path=tmp_path,
    )
    fake_notifier = SimpleNamespace(
        notify_failed=AsyncMock(),
        notify_started=AsyncMock(),
        notify_completed=AsyncMock(),
    )
    from provisioner.fingerprint import DeviceFingerprint, DeviceType

    fp = DeviceFingerprint(
        device_type=DeviceType.CAMBIUM,
        model="ePMP 3000L",
        firmware_version="4.7.0",
    )
    monkeypatch.setattr("provisioner.db.get_db", AsyncMock(return_value=fake_db))
    monkeypatch.setattr("provisioner.main.get_store", lambda: fake_store)
    monkeypatch.setattr("provisioner.main.get_notifier", lambda: fake_notifier)
    monkeypatch.setattr("provisioner.main.identify_device", AsyncMock(return_value=fp))
    monkeypatch.setattr("provisioner.web.websocket.notify_provisioning_started", AsyncMock())
    monkeypatch.setattr("provisioner.web.websocket.notify_provisioning_progress", AsyncMock())
    monkeypatch.setattr("provisioner.web.websocket.notify_provisioning_completed", AsyncMock())
    monkeypatch.setattr("provisioner.web.websocket.notify_port_change", AsyncMock())

    ok = await prov._provision_port_device(1, "cambium", "169.254.1.1")
    assert ok is False
    prov.handler_manager.provision_device.assert_not_awaited()
    assert any(
        "checksum" in str(call.kwargs.get("error_message", "")).lower()
        for call in fake_db.update_job.await_args_list
    )


@pytest.mark.asyncio
async def test_firmware_checker_rejects_traversal_filename_and_records_sha256(tmp_path):
    fw_root = tmp_path / "firmware"
    fw_root.mkdir()
    manager = FirmwareManager(str(fw_root))
    checker = FirmwareChecker(
        config={"enabled": True, "sources": {}},
        firmware_manager=manager,
        firmware_path=fw_root,
    )

    class FakeSource:
        async def download(self, fw, dest: Path) -> bool:
            dest.write_bytes(b"firmware-image")
            return True

    traversal_fw = RemoteFirmwareInfo(
        vendor="cambium",
        model="default",
        version="5.11.1",
        filename="../escaped.img",
        download_url="https://example.com/escaped.img",
    )
    with pytest.raises(ValueError, match="Unsafe firmware filename"):
        await checker._download_firmware("cambium", traversal_fw, FakeSource())

    good_fw = RemoteFirmwareInfo(
        vendor="cambium",
        model="default",
        version="5.11.1",
        filename="epmp-5.11.1.img",
        download_url="https://example.com/epmp-5.11.1.img",
    )
    await checker._download_firmware("cambium", good_fw, FakeSource())
    expected_sha = hashlib.sha256(b"firmware-image").hexdigest()
    assert good_fw.sha256 == expected_sha
    assert stat.S_IMODE((fw_root / "cambium" / "epmp-5.11.1.img").stat().st_mode) == 0o640
    manifest_text = (tmp_path / "manifest.yaml").read_text()
    assert expected_sha in manifest_text


# ---------------------------------------------------------------------------
# Templates and script hardening regression checks
# ---------------------------------------------------------------------------

def test_web_templates_escape_untrusted_fields():
    index_html = (ROOT / "provisioner/web/templates/index.html").read_text()
    files_html = (ROOT / "provisioner/web/templates/files.html").read_text()
    firmware_html = (ROOT / "provisioner/web/templates/firmware.html").read_text()
    setup_html = (ROOT / "provisioner/web/templates/setup.html").read_text()

    assert "${escapeHtml(job.device_model || '')}" in index_html
    assert "${escapeHtml(identLabel)}" in index_html
    assert "${escapeHtml(value)}" in index_html

    assert "editConfig(${JSON.stringify(p.path)})" not in files_html
    assert "deleteConfig(${JSON.stringify(p.path)})" not in files_html
    assert ".replace(/\"/g, '&quot;')" in files_html
    assert ".replace(/\"/g, '&quot;')" in firmware_html
    assert 'id="bundle-export-system"' not in setup_html


def test_pi_key_install_before_account_creation(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "boot").mkdir()
    subprocess.run(
        [
            "bash",
            "-ec",
            """
        log_info() { :; }
        chroot() { return 1; }
        ROOTFS=$1
        BOOT_DIR=$1/boot
        KIOSK=false
        PROVISIONER_SSH_PUBKEY=fixture
        unset PROVISIONER_PI_PASSWORD_HASH
        source image/config/rpi-config.sh
            """,
            "bash",
            str(tmp_path),
        ],
        cwd=ROOT,
        check=True,
    )
    assert (tmp_path / "boot/userconf.txt").read_text() == "pi:*\n"
    key = tmp_path / "etc/ssh/authorized_keys/pi"
    assert key.read_text() == "fixture\n"
    assert stat.S_IMODE(key.stat().st_mode) == 0o644
    config = tmp_path / "etc/ssh/sshd_config.d/90-provisioner-hardening.conf"
    assert "/etc/ssh/authorized_keys/%u" in config.read_text()


def test_scripts_avoid_eval_setcap_and_hardcoded_image_passwords():
    setup_switch = (ROOT / "scripts/setup_switch.sh").read_text()
    install_sh = (ROOT / "scripts/install.sh").read_text()
    chroot_sh = (ROOT / "image/chroot-install.sh").read_text()
    opi_sh = (ROOT / "image/config/opi-config.sh").read_text()
    rpi_sh = (ROOT / "image/config/rpi-config.sh").read_text()
    first_boot = (ROOT / "image/first-boot.sh").read_text()

    non_comment_switch_lines = [
        line.strip()
        for line in setup_switch.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert not any(line.startswith("eval ") or " eval " in line for line in non_comment_switch_lines)
    assert "setcap " not in install_sh
    assert 'systemctl enable "${SERVICE_NAME}"\n' not in install_sh
    assert "setcap " not in chroot_sh
    assert "root:provisioner" not in opi_sh
    assert "USER_HASH='$6$" not in rpi_sh
    assert 'sed -i "s|^${key}=' not in first_boot

    # Verify syntax of all modified bash scripts.
    for script in (
        ROOT / "scripts/setup_switch.sh",
        ROOT / "scripts/install.sh",
        ROOT / "image/chroot-install.sh",
        ROOT / "image/config/opi-config.sh",
        ROOT / "image/config/rpi-config.sh",
        ROOT / "image/first-boot.sh",
    ):
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, f"bash -n failed for {script}: {result.stderr}"
