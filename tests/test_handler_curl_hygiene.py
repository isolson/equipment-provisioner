"""Regression tests keeping secrets out of curl argv and validating firmware names."""

import json

from provisioner.firmware_sources.mikrotik import MikrotikFirmwareSource
from provisioner.firmware_sources.tachyon import TachyonFirmwareSource
from provisioner.handlers.cambium import CambiumHandler
from provisioner.handlers.tarana import TaranaHandler
from provisioner.handlers.ubiquiti import UbiquitiHandler
from stubs import StubResponse, StubSession


async def test_ubiquiti_curl_paths_keep_secrets_out_of_argv(fake_curl, fast_sleep):
    secret_pw = "ubnt-secret-pass-99"
    secret_tok = "wave-auth-token-99"
    secret_comm = "snmp-secret-comm-99"

    h = UbiquitiHandler(
        ip="192.168.1.20",
        credentials={"username": "ubnt", "password": secret_pw},
        interface="eth0.1991",
    )

    seen_stdin = []

    def handler(argv, stdin):
        stdin_text = (stdin or b"").decode("utf-8", errors="ignore")
        seen_stdin.append(stdin_text)
        if "/user/login" in stdin_text:
            return (0, f"HTTP/1.1 200 OK\r\nx-auth-token: {secret_tok}\r\n\r\n{{\"error\":0}}")
        if "/system/users" in stdin_text:
            return (0, json.dumps({"username": "ubnt", "error": 0}))
        if "/services" in stdin_text:
            return (0, json.dumps({"snmpAgent": {"enabled": True}}))
        if "/system/airos/configuration" in stdin_text:
            if "PUT" in argv:
                return (0, json.dumps({"error": 0}))
            return (0, json.dumps({"system": {"hostname": "AP-1"}}))
        if "/system/reboot" in stdin_text:
            return (0, json.dumps({"error": 0}))
        return (0, json.dumps({"identification": {"model": "Wave-Nano", "firmwareVersion": "3.2.0"}}))

    fake_curl.set_input_handler(handler)

    assert await h._connect_curl() is True
    assert h._auth_token == secret_tok
    assert (await h._get_info_curl()).model == "Wave-Nano"
    assert await h._set_password_curl("new-secret-pw-88", "ubnt") is True
    assert await h._configure_snmp_curl(secret_comm, "loc", "ops", True) is True
    assert await h._apply_config_curl({"system": {"hostname": "AP-1"}}) is True
    assert await h._reboot_curl() is True

    # No secret or token may appear anywhere in subprocess argv.
    for call in fake_curl.calls:
        joined = " ".join(call)
        assert "--config" in call
        assert secret_pw not in joined
        assert "new-secret-pw-88" not in joined
        assert secret_tok not in joined
        assert secret_comm not in joined
        assert "x-auth-token" not in joined


async def test_cambium_curl_paths_keep_stok_out_of_argv(fake_curl):
    secret_stok = "cambium-session-stok-999"
    h = CambiumHandler(
        ip="169.254.1.1",
        credentials={"username": "admin", "password": "pw"},
        interface="eth0.1991",
    )
    h._base_url = "https://169.254.1.1"
    h._stok = secret_stok
    h._use_cgi = True
    h._cookie_file = "/tmp/fake-cookie"

    fake_curl.set_input_handler(
        lambda argv, stdin: (0, json.dumps({"template_props": {"applyFinished": 1}, "success": 1}))
    )

    assert await h._poll_config_apply_status(timeout=5, interval=0.01) is True
    await h._send_bare_reboot()

    assert fake_curl.calls
    for call in fake_curl.calls:
        assert all(secret_stok not in arg for arg in call)
        assert all(";stok=" not in arg for arg in call)


async def test_tarana_curl_test_passes_credentials_via_stdin(fake_curl):
    secret_pw = "tarana-secret-pw-77"
    h = TaranaHandler(
        ip="169.254.100.1",
        credentials={"username": "admin", "password": secret_pw},
        interface="eth0.1991",
    )
    seen_stdin = []

    def handler(argv, stdin):
        seen_stdin.append((stdin or b"").decode("utf-8", errors="ignore"))
        return (0, b"\x00\x00\x00\x00\x00", b"")

    fake_curl.set_input_handler(handler)
    await h._curl_test_gnmi()

    assert fake_curl.calls
    argv = fake_curl.calls[0]
    assert "--config" in argv
    assert "-v" not in argv
    assert all(secret_pw not in arg for arg in argv)
    assert any(secret_pw in text for text in seen_stdin)


async def test_firmware_sources_reject_path_traversal_filenames_and_versions():
    tachyon = TachyonFirmwareSource(config={"channel": "release"})
    malicious_html = (
        '<a href="https://tachyon-networks.com/fw/tna-30x/1.12.3/../../evil.bin">bad</a>'
        '<a href="https://tachyon-networks.com/fw/tna-30x/1.12.3/tna-30x-1.12.3-r54970-sysupgrade.bin">good</a>'
    )
    session = StubSession(default=StubResponse(200, malicious_html))
    found = await tachyon._scrape_page(session, "tna-30x", "https://example.invalid", "release")
    assert [fw.filename for fw in found] == ["tna-30x-1.12.3-r54970-sysupgrade.bin"]

    mikrotik = MikrotikFirmwareSource(config={"channel": "long-term"})
    bad_session = StubSession(default=StubResponse(200, "../../etc/passwd 1700000000"))
    version, _date = await mikrotik._fetch_latest_version(bad_session, "long-term")
    assert version is None
