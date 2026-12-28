"""MikroTik RouterOS device handler."""

import asyncio
import ipaddress
import logging
import os
import re
import socket
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiohttp

from .base import BaseHandler, DeviceInfo

logger = logging.getLogger(__name__)


class MikrotikHandler(BaseHandler):
    """Handler for MikroTik RouterOS devices."""

    supports_manual_netinstall = True
    manual_netinstall_label = "MikroTik recovery (Netinstall)"
    supports_network_modes = True
    network_mode_descriptions = {
        "router": "ether1 WAN; ether2/4/5 trunks; ether3/SFP Internal access. VLANs 10/20/40/70 with DHCP, NAT and isolation. Management: 192.168.10.1.",
        "switch": "ether1 uplink; ether2/4/5 trunks; ether3/SFP Internal access. VLANs 10/20/40/70; no routing or DHCP server. Management: 192.168.10.2.",
    }
    network_mode_management_note = "Internal VLAN 10 is native/untagged; 20/40/70 are tagged on trunks. Current login is retained. Syslog and NTP: 100.126.15.28. Applying replaces this bench profile."

    @classmethod
    def discovery_arp_source(cls, ip: str) -> Optional[str]:
        from .mikrotik_business import MANAGEMENT_IPS
        # ARP bypasses overlapping host management routes and source-restricted
        # ICMP. The original factory source is already assigned on bench VLANs.
        return "192.168.88.11" if ip == "192.168.88.1" or ip in MANAGEMENT_IPS.values() else None

    async def connect_network_mode(self) -> bool:
        from . import mikrotik_business
        return await mikrotik_business.connect(self)

    @classmethod
    def network_mode_labels_for_model(cls, model: Optional[str]) -> Dict[str, str]:
        """Wired role choices; exact hardware is checked again before writing."""
        if (model or "").strip().lower() == "hex s":
            return {"router": "Business router", "switch": "Business switch"}
        return {}

    async def network_mode_state(self) -> Dict[str, Any]:
        """Read the factory-layout contract without exposing configuration secrets."""
        from . import mikrotik_business
        marker = (await self._run_command(":put [/system note get note]")).strip()
        if marker.startswith(mikrotik_business.PROFILE_MARKER):
            mode = marker[len(mikrotik_business.PROFILE_MARKER):]
            if mode not in mikrotik_business.MANAGEMENT_IPS:
                raise ValueError("Unknown managed business profile")
            state = await mikrotik_business.read_state(self, mode)
            info = await self.get_info()
            state.update(model=info.model, firmware=info.firmware_version, architecture=info.hardware_version)
            return state
        queries = {
            "model": "/system resource get board-name",
            "architecture": "/system resource get architecture-name",
            "firmware": "/system resource get version",
            "forward_ipv4": "/ip settings get ip-forward",
            "forward_ipv6": "/ipv6 settings get forward",
        }
        state = {}
        for key, query in queries.items():
            state[key] = (await self._run_command(":put [%s]" % query)).strip()
        for key in ("forward_ipv4", "forward_ipv6"):
            state[key] = {"true": "yes", "false": "no"}.get(state[key], state[key])
        counts = {
            "bridges": "/interface bridge find",
            "standard_bridge": '/interface bridge find where name="bridge"',
            "ethernet_ports": "/interface ethernet find",
            "wan_bridged": '/interface bridge port find where interface="ether1" and bridge="bridge"',
            "lan_bridged": '/interface bridge port find where bridge="bridge" and interface!="ether1"',
            "nat_rules": "/ip firewall nat find",
            "standard_nat": '/ip firewall nat find where comment="defconf: masquerade" and action="masquerade"',
            "nat_enabled": "/ip firewall nat find where disabled=no",
            "dhcp_servers": "/ip dhcp-server find",
            "standard_dhcp_server": '/ip dhcp-server find where name="defconf" and interface="bridge"',
            "dhcp_servers_enabled": "/ip dhcp-server find where disabled=no",
            "dhcp_clients": "/ip dhcp-client find",
            "wan_dhcp_client": '/ip dhcp-client find where interface="ether1"',
            "dhcp_clients_enabled": "/ip dhcp-client find where disabled=no",
            "management_address": '/ip address find where address="192.168.88.1/24" and interface="bridge" and disabled=no',
            "fleet_scripts": '/system script find where name="phone-home"',
        }
        for key, query in counts.items():
            state[key] = int((await self._run_command(":put [:len [%s]]" % query)).strip())
        state["mode"] = self._network_mode_from_state(state)
        return state

    @staticmethod
    def _network_mode_from_state(state: Dict[str, Any]) -> str:
        flags = tuple(state.get(k) for k in (
            "wan_bridged", "nat_enabled", "dhcp_servers_enabled", "dhcp_clients_enabled",
        ))
        forwarding = (state.get("forward_ipv4"), state.get("forward_ipv6"))
        if flags == (0, 1, 1, 1) and forwarding == ("yes", "yes"):
            return "router"
        if flags == (1, 0, 0, 0) and forwarding == ("no", "no"):
            return "switch"
        return "custom"

    @staticmethod
    def _validate_network_mode_layout(state: Dict[str, Any]) -> None:
        """Refuse to repurpose an unknown model or overwrite a custom layout."""
        if state.get("profile") == "business-v1":
            if (state.get("model"), state.get("architecture"), state.get("firmware")) != ("hEX S", "arm", "7.23.5") or not state.get("checks", {}).get("physical_ports"):
                raise ValueError("Unqualified business profile hardware")
            return
        expected = {
            "model": "hEX S", "architecture": "arm", "bridges": 1,
            "standard_bridge": 1, "ethernet_ports": 6, "lan_bridged": 5,
            "nat_rules": 1, "standard_nat": 1, "dhcp_servers": 1,
            "standard_dhcp_server": 1, "dhcp_clients": 1, "wan_dhcp_client": 1,
            "management_address": 1, "fleet_scripts": 0,
        }
        if any(state.get(key) != value for key, value in expected.items()):
            raise ValueError("The device does not match the supported hEX S factory port layout")
        if any(state.get(key) not in (0, 1) for key in (
            "wan_bridged", "nat_enabled", "dhcp_servers_enabled", "dhcp_clients_enabled",
        )) or any(state.get(key) not in ("yes", "no") for key in (
            "forward_ipv4", "forward_ipv6",
        )):
            raise ValueError("Unrecognized network-mode state requires review")

    def validate_network_mode_layout(self, state: Dict[str, Any]) -> None:
        self._validate_network_mode_layout(state)

    async def apply_network_mode(self, mode: str) -> Dict[str, Any]:
        """Apply and verify the complete hardware-qualified business profile."""
        from . import mikrotik_business
        if mode not in mikrotik_business.MANAGEMENT_IPS:
            raise ValueError("Unknown network mode")
        before = await self.network_mode_state()
        self._validate_network_mode_layout(before)
        if before.get("profile") == "business-v1" and before["mode"] == mode and all(before["checks"].values()):
            return before
        return await mikrotik_business.apply(self, mode)

    async def network_mode_advanced_state(self):
        from . import mikrotik_business
        state = await mikrotik_business.advanced_state(self)
        options = []
        # No caller supplies the transient per-device RoMON secret yet, so the
        # UI cannot enable RoMON. Show the option only while RoMON is on, so the
        # operator can turn it off.
        if state["romon_enabled"]:
            options.append({"key": "romon_enabled", "label": "RoMON on Internal access port ether3", "checked": True, "description": "Clear to disable RoMON. Enabling RoMON needs a per-device secret from the management contract; that path is not available yet."})
        options.append({"key": "prepare_wireguard", "label": "Prepare on-device management access", "checked": False, "description": "Generates the disabled wg-management key on the device and shows only its public half. No private key is read or stored; the interface stays disabled until a concentrator peer is configured."})
        return {"options": options, "status": state["wireguard_status"], "public_key": state["wireguard_public_key"]}

    async def validate_network_mode_advanced(self, options):
        from . import mikrotik_business

        if set(options) - {"romon_enabled", "prepare_wireguard"}:
            raise ValueError("Unknown advanced management option")
        if options.get("romon_enabled"):
            state = await mikrotik_business.advanced_state(self)
            if not state["romon_enabled"]:
                raise ValueError("Enabling RoMON requires a per-device secret from the management contract")

    async def apply_network_mode_advanced(self, options):
        from . import mikrotik_business
        await self.validate_network_mode_advanced(options)
        # A checked box keeps the existing RoMON settings and secret.
        romon = False if options.get("romon_enabled") is False else None
        return await mikrotik_business.apply_advanced(
            self, romon, options.get("prepare_wireguard", False)
        )

    async def accept_business_credentials(
        self,
        client,
        *,
        job_id: str,
        bench_upstream_sha: str,
        render_sha256: str,
        state: str = "unassigned-business-router",
    ) -> Dict[str, Any]:
        """Standardize the login through the Ops render-credential contract.

        Releases the per-device ``localadmin`` password transiently, replaces
        the consumed label login and verifies it (fresh works, old fails), then
        reports verified completion. This is the credential/deployment
        acceptance step, kept separate from network-policy verification. It
        persists no secret and raises on any failure; the device always keeps a
        working login (see ``mikrotik_business.accept_credentials``). ``client``
        is a ``RenderCredentialClient`` built from config; when credential
        acceptance is not configured the caller passes ``None`` and skips this.
        """
        from . import mikrotik_business
        info = await self.get_info()
        if not info.serial_number:
            raise ValueError("Device serial is required for credential acceptance")
        previous_credentials = dict(self.credentials) if isinstance(self.credentials, dict) else None
        release = await client.release(
            job_id=job_id,
            serial=info.serial_number,
            state=state,
            board_name=info.model or "",
            bench_upstream_sha=bench_upstream_sha,
        )
        result = await mikrotik_business.accept_credentials(
            self, release, previous_credentials=previous_credentials
        )
        post = await self.network_mode_state()
        readback_passed = post.get("profile") == "business-v1" and bool(post.get("checks")) and all(post["checks"].values())
        uploaded_file_removed = await mikrotik_business.uploaded_profile_removed(self)
        # Attest only verified facts. Send no completion when a check fails;
        # Ops then keeps the version pending.
        if not (readback_passed and result["local_login_verified"] and uploaded_file_removed):
            raise RuntimeError("Credential acceptance checks did not pass; completion not sent")
        await client.complete(
            job_id=job_id,
            serial=info.serial_number,
            render_sha256=render_sha256,
            readback_passed=readback_passed,
            local_login_passed=result["local_login_verified"],
            uploaded_file_removed=uploaded_file_removed,
        )
        return {
            "credential_accepted": True,
            "previous_login_disabled": result["previous_login_disabled"],
            "seed_id": release.seed_id,
            "secret_version": release.secret_version,
        }

    # Try common MikroTik defaults before failing to UI prompt
    DEFAULT_CREDENTIALS = [
        {"username": "admin", "password": "admin"},
        {"username": "admin", "password": ""},
    ]

    def __init__(
        self,
        ip: str,
        credentials: Dict[str, str],
        interface: Optional[str] = None,
        alternate_credentials: Optional[list] = None,
    ):
        super().__init__(ip, credentials, interface)
        self._ssh = None
        self._bind_ip_cache: Optional[str] = None
        self._credentials_confirmed = False
        self._alternate_credentials = alternate_credentials or []
        self.login_error: Optional[str] = None
        # The actual `universal-vN` stamp read off the device post-import, set
        # by verify_base_flash_applied(). Lets registration report the real
        # version rather than the floor reference.
        self.base_flash_version_detected: Optional[str] = None

    @property
    def device_type(self) -> str:
        return "mikrotik"

    @property
    def supports_dual_bank(self) -> bool:
        # RouterOS is single-bank from provisioning perspective.
        return False

    def firmware_lookup_key(self, device_info: Optional[DeviceInfo]) -> Optional[str]:
        """Prefer the RouterOS architecture over the model name.

        RouterOS packages are per-architecture (mipsbe, arm, arm64, ...), not
        per-model, and ``get_info()`` stores the architecture in
        ``hardware_version``. Fall back to the base behavior (model) when the
        architecture is unknown.
        """
        if device_info and device_info.hardware_version:
            return device_info.hardware_version
        return super().firmware_lookup_key(device_info)

    def provisioning_step_plan(
        self,
        has_config: bool,
        dual_bank: bool,
        need_fw1: bool,
        need_fw2: bool,
    ) -> list[Dict[str, str]]:
        """Use RouterOS terminology for the standard (non-Netinstall) flow."""
        plan = super().provisioning_step_plan(
            has_config=has_config,
            dual_bank=dual_bank,
            need_fw1=need_fw1,
            need_fw2=need_fw2,
        )
        labels = {
            "firmware_banks": "Software check",
            "firmware_update_1": "RouterOS software",
            "verify": "Software verify",
        }
        for item in plan:
            if item["key"] in labels:
                item["label"] = labels[item["key"]]
        return plan

    def validate_firmware_for_model(self, firmware_path: str, model: str) -> tuple[bool, str]:
        """Validate RouterOS package before upload."""
        filename = Path(firmware_path).name.lower()
        if not filename.endswith(".npk"):
            return False, f"Firmware mismatch: expected .npk for MikroTik, got '{filename}'"
        if "routeros" not in filename:
            return False, f"Firmware mismatch: expected RouterOS package, got '{filename}'"

        # If architecture is known, ensure package matches it (e.g., mipsbe, arm, arm64).
        arch = None
        if self._device_info and self._device_info.hardware_version:
            arch = self._device_info.hardware_version.lower()
        if arch and arch not in filename:
            return False, (
                f"Firmware mismatch: device architecture '{arch}' not found in filename '{filename}'"
            )
        return True, ""

    async def connect(self) -> bool:
        """Connect to MikroTik over SSH and confirm login."""
        self.login_error = None
        last_error = None
        saw_auth_error = False

        for creds in self._credential_candidates():
            username = creds.get("username", "admin")
            password = creds.get("password", "")
            try:
                conn = await self._open_ssh_connection(username=username, password=password)
                probe = await conn.run("/system identity print", check=False)
                if probe.exit_status == 0:
                    self._ssh = conn
                    self.credentials = {"username": username, "password": password}
                    self._connected = True
                    self._credentials_confirmed = True
                    logger.info(f"Connected to MikroTik at {self.ip} as {username}")
                    return True

                conn.close()
                await conn.wait_closed()
                if probe.stderr:
                    last_error = "SSH login probe failed"

            except Exception as exc:
                # SSH errors and server replies can echo credentials. Classify
                # locally, but never put their text into logs or kiosk state.
                err = str(exc).lower()
                last_error = "SSH connection failed"
                if any(x in err for x in ("permission denied", "authentication", "invalid password")):
                    saw_auth_error = True
                logger.debug("MikroTik SSH connection attempt failed for %s", self.ip)

        if saw_auth_error:
            self.login_error = "Invalid credentials - please enter correct password"
        else:
            self.login_error = last_error or "Device not reachable"
        logger.error(f"Failed to connect to MikroTik at {self.ip}: {self.login_error}")
        return False

    async def disconnect(self) -> None:
        """Disconnect from the device."""
        if self._ssh:
            try:
                self._ssh.close()
                await self._ssh.wait_closed()
            except Exception:
                pass
            self._ssh = None

        self._connected = False
        logger.info(f"Disconnected from MikroTik at {self.ip}")

    async def get_info(self) -> DeviceInfo:
        """Get device information from RouterOS."""
        resource = self._parse_kv_output(await self._run_command("/system resource print as-value"))
        identity = self._parse_kv_output(await self._run_command("/system identity print as-value"))
        routerboard = self._parse_kv_output(
            await self._run_command("/system routerboard print as-value", allow_failure=True)
        )

        # RouterOS CLI output can vary across versions/terminal modes.
        # Fall back to direct getters so architecture/version are always available.
        arch_name = resource.get("architecture-name") or (
            await self._run_command(":put [/system resource get architecture-name]", allow_failure=True)
        ).strip()
        ros_version = resource.get("version") or (
            await self._run_command(":put [/system resource get version]", allow_failure=True)
        ).strip()
        board_name = resource.get("board-name") or (
            await self._run_command(":put [/system resource get board-name]", allow_failure=True)
        ).strip()
        identity_name = identity.get("name") or (
            await self._run_command(":put [/system identity get name]", allow_failure=True)
        ).strip()

        info = DeviceInfo(
            device_type=self.device_type,
            ip_address=self.ip,
            model=board_name or None,
            firmware_version=self._normalize_version(ros_version) or None,
            hardware_version=arch_name or None,
            hostname=identity_name or None,
        )

        if resource.get("uptime"):
            info.uptime = self._parse_uptime(resource["uptime"])

        info.extra["cpu"] = resource.get("cpu")
        info.extra["memory_total"] = resource.get("total-memory")
        info.extra["memory_free"] = resource.get("free-memory")

        if routerboard:
            info.serial_number = routerboard.get("serial-number")
            info.extra["current_firmware"] = routerboard.get("current-firmware")
            info.extra["upgrade_firmware"] = routerboard.get("upgrade-firmware")

        # Same fallback pattern as architecture/version above: the bridge-bootstrap
        # topology + as-value parsing can drop serial-number on some firmwares;
        # the direct getter is always reliable. Contract registration requires
        # a real serial — UNKNOWN must never reach the wifi-api.
        if not info.serial_number:
            fallback_serial = (
                await self._run_command(
                    ":put [/system/routerboard/get serial-number]", allow_failure=True
                )
            ).strip()
            if fallback_serial:
                info.serial_number = fallback_serial

        mac = await self._run_command(
            ":put [/interface ethernet get [find default-name=ether1] mac-address]",
            allow_failure=True,
        )
        if mac:
            info.mac_address = mac.strip().upper()
        else:
            iface_dump = await self._run_command("/interface ethernet print as-value", allow_failure=True)
            match = re.search(r"mac-address=([0-9A-Fa-f:]{17})", iface_dump)
            if match:
                info.mac_address = match.group(1).upper()

        self._device_info = info
        return info

    async def get_firmware_banks(self) -> Dict[str, Any]:
        """Return RouterOS + RouterBOOT versions for UI visibility."""
        resource = self._parse_kv_output(await self._run_command("/system resource print as-value"))
        routerboard = self._parse_kv_output(
            await self._run_command("/system routerboard print as-value", allow_failure=True)
        )

        ros_version_raw = resource.get("version") or (
            await self._run_command(":put [/system resource get version]", allow_failure=True)
        ).strip() or "unknown"
        ros_version = self._normalize_version(ros_version_raw) or "unknown"
        rb_current = self._normalize_version(routerboard.get("current-firmware") if routerboard else None)
        rb_upgrade = self._normalize_version(routerboard.get("upgrade-firmware") if routerboard else None)
        rb_version = rb_current or ros_version

        bank2_display = rb_version
        if rb_current and rb_upgrade and rb_current != rb_upgrade:
            bank2_display = f"{rb_current} -> {rb_upgrade}"

        return {
            "bank1": ros_version,           # RouterOS package version
            "bank2": rb_version,            # RouterBOOT firmware version
            "active": 1,                    # Single-bank from UI perspective
            "bank1_display": ros_version_raw,
            "bank2_display": bank2_display,
        }

    @staticmethod
    def _normalize_version(version: Optional[str]) -> str:
        """Normalize RouterOS/RouterBOOT version for comparisons."""
        if not version:
            return ""
        # RouterOS can report values like "7.20.8 (long-term)".
        return version.strip().split()[0]

    def _parse_uptime(self, uptime_str: str) -> int:
        """Parse RouterOS uptime string like 1w2d3h4m5s to seconds."""
        total = 0
        patterns = [
            (r"(\d+)w", 604800),
            (r"(\d+)d", 86400),
            (r"(\d+)h", 3600),
            (r"(\d+)m", 60),
            (r"(\d+)s", 1),
        ]
        for pattern, multiplier in patterns:
            match = re.search(pattern, uptime_str)
            if match:
                total += int(match.group(1)) * multiplier
        return total

    async def backup_config(self) -> bytes:
        """Export RouterOS configuration."""
        config = await self._run_command("/export hide-sensitive")
        return config.encode("utf-8")

    async def apply_config(self, config: Dict[str, Any]) -> bool:
        """Apply configuration dictionary.

        MikroTik provisioning should use .rsc templates; inline dict config
        isn't a stable cross-model contract.
        """
        logger.error("Inline MikroTik config dict is not supported; use a .rsc config file")
        return False

    async def apply_config_file(self, config_path: str) -> bool:
        """Upload and import .rsc config file."""
        config_file = Path(config_path)
        if not config_file.exists():
            logger.error(f"Config file not found: {config_path}")
            return False

        try:
            await self._ensure_ssh()

            remote_name = "provision-config.rsc"
            async with self._ssh.start_sftp_client() as sftp:
                await sftp.put(config_path, remote_name)

            result = await self._ssh.run(f"/import file-name={remote_name}", check=False)
            output = ((result.stdout or "") + "\n" + (result.stderr or "")).lower()
            if result.exit_status != 0 or "failure" in output or "error" in output:
                # RouterOS can echo a credential-bearing line on import failure.
                logger.error("Config import failed on %s; device output withheld", self.ip)
                return False

            logger.info(f"Config file applied to {self.ip}")
            return True
        except Exception:
            logger.error("Failed to apply MikroTik config file; error details withheld")
            return False

    async def upload_firmware(self, firmware_path: str, bank: Optional[int] = None) -> bool:
        """Upload RouterOS package to device."""
        firmware_file = Path(firmware_path)
        if not firmware_file.exists():
            logger.error(f"Firmware file not found: {firmware_path}")
            return False

        try:
            await self._ensure_ssh()
            async with self._ssh.start_sftp_client() as sftp:
                await sftp.put(firmware_path, firmware_file.name)

            logger.info(f"Firmware uploaded to {self.ip}: {firmware_file.name}")
            return True
        except Exception as exc:
            logger.error(f"Failed to upload firmware: {exc}")
            return False

    async def update_firmware(self, bank: Optional[int] = None) -> bool:
        """Stage RouterBOARD firmware upgrade (RouterOS package is applied on reboot)."""
        try:
            rb = self._parse_kv_output(
                await self._run_command("/system routerboard print as-value", allow_failure=True)
            )
            if rb:
                current = rb.get("current-firmware")
                upgrade = rb.get("upgrade-firmware")
                if current and upgrade and current != upgrade:
                    await self._run_command("/system routerboard upgrade")
                    logger.info(f"RouterBOARD firmware upgrade scheduled on {self.ip}: {current} -> {upgrade}")
            return True
        except Exception as exc:
            logger.error(f"Failed to schedule firmware update on {self.ip}: {exc}")
            return False

    async def reboot(self) -> bool:
        """Reboot device."""
        try:
            await self._run_command("/system reboot", allow_failure=True)
            logger.info(f"Reboot initiated on {self.ip}")
            return True
        except Exception as exc:
            # SSH disconnect is expected during reboot.
            err = str(exc).lower()
            if any(x in err for x in ("disconnect", "connection", "closed")):
                return True
            logger.error(f"Failed to reboot {self.ip}: {exc}")
            return False

    async def get_firmware_version(self) -> str:
        """Get current RouterOS version."""
        resource = self._parse_kv_output(await self._run_command("/system resource print as-value"))
        return self._normalize_version(resource.get("version")) or "unknown"

    async def wait_for_reboot(self, timeout: int = 180) -> bool:
        """Wait for device to reboot and accept SSH again.

        Distinguishes "network down" (connection-refused / timeout — device
        rebooting) from "network up, auth failed" (PermissionDenied — device
        booted but credentials are wrong). The latter means the device IS
        back; we just can't log in, so we surface a different failure note.
        """
        import asyncssh

        logger.info(f"Waiting for {self.ip} to come back online...")
        await asyncio.sleep(3)

        start = asyncio.get_event_loop().time()
        saw_offline = False
        last_auth_failure = False

        while asyncio.get_event_loop().time() - start < timeout:
            try:
                conn = await self._open_ssh_connection(
                    username=self.credentials.get("username", "admin"),
                    password=self.credentials.get("password", ""),
                )
                conn.close()
                await conn.wait_closed()

                # If we observed a disconnect period, this is a real post-reboot return.
                elapsed = asyncio.get_event_loop().time() - start
                if saw_offline or elapsed >= 20:
                    logger.info(f"{self.ip} is back online")
                    return True
            except asyncssh.PermissionDenied:
                # Device is reachable but our credentials don't work. That's
                # a "back online" signal for connectivity purposes, but the
                # caller will still fail at the next step (connect()). Track
                # so the timeout message can be more informative.
                last_auth_failure = True
                saw_offline = True
            except Exception:
                saw_offline = True

            await asyncio.sleep(5)

        if last_auth_failure:
            logger.error(
                f"{self.ip} is reachable but rejected credentials within {timeout}s "
                f"(user={self.credentials.get('username')!r}) — check post-flash auth setup"
            )
        else:
            logger.error(f"{self.ip} did not come back online within {timeout}s")
        return False

    def _credential_candidates(self) -> list[Dict[str, str]]:
        """Build ordered credential attempts with de-duplication."""
        candidates: list[Dict[str, str]] = []

        def add(creds: Optional[Dict[str, str]]):
            if not creds:
                return
            candidate = {
                "username": creds.get("username", "admin"),
                "password": creds.get("password", ""),
            }
            if candidate not in candidates:
                candidates.append(candidate)

        configured = {
            "username": self.credentials.get("username", "admin"),
            "password": self.credentials.get("password", ""),
        }

        if self._credentials_confirmed:
            add(configured)
            for default in self.DEFAULT_CREDENTIALS:
                add(default)
        else:
            default_passwords = {d["password"] for d in self.DEFAULT_CREDENTIALS}
            configured_is_custom = configured["password"] not in default_passwords
            if configured_is_custom:
                add(configured)
            for default in self.DEFAULT_CREDENTIALS:
                add(default)
            if not configured_is_custom:
                add(configured)

        for alt in self._alternate_credentials:
            add(alt)

        return candidates

    async def _ensure_ssh(self) -> None:
        """Ensure active SSH connection."""
        if self._ssh:
            return
        if not await self.connect():
            raise RuntimeError(self.login_error or "Failed to connect")

    async def _open_ssh_connection(self, username: str, password: str):
        """Open SSH session, binding traffic to the selected VLAN interface when configured."""
        import asyncssh

        kwargs: Dict[str, Any] = {
            "username": username,
            "password": password,
            "known_hosts": None,
            "client_keys": None,
            "agent_path": None,
            "connect_timeout": 10,
        }

        if self.interface:
            sock = await self._create_bound_socket(port=22)
            kwargs["sock"] = sock

        return await asyncssh.connect(self.ip, **kwargs)

    async def _create_bound_socket(self, port: int) -> socket.socket:
        """Create and connect a socket bound to the configured interface."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10.0)

        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode())
        except OSError as exc:
            logger.warning(f"Could not bind socket to {self.interface}: {exc}")

        bind_ip = await self._get_interface_bind_ip()
        if bind_ip:
            try:
                sock.bind((bind_ip, 0))
            except OSError as exc:
                logger.warning(f"Could not bind source IP {bind_ip} for {self.ip}: {exc}")

        try:
            await asyncio.to_thread(sock.connect, (self.ip, port))
            sock.setblocking(False)
            return sock
        except Exception:
            sock.close()
            raise

    async def _get_interface_bind_ip(self) -> Optional[str]:
        """Pick best source IP from interface addresses for this target device IP."""
        if self._bind_ip_cache:
            return self._bind_ip_cache

        if not self.interface:
            return None

        proc = await asyncio.create_subprocess_exec(
            "ip", "-4", "-o", "addr", "show", "dev", self.interface,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await proc.communicate()
        if proc.returncode != 0:
            return None

        addrs = []
        for line in stdout.decode().splitlines():
            match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", line)
            if match:
                addrs.append(match.group(1))

        if not addrs:
            return None

        target = ipaddress.ip_address(self.ip)

        def same_24(candidate: str) -> bool:
            try:
                return ipaddress.ip_address(candidate) in ipaddress.ip_network(f"{target}/24", strict=False)
            except Exception:
                return False

        # Prefer same /24 for default CPE subnets (e.g., 192.168.88.x).
        for addr in addrs:
            if same_24(addr):
                self._bind_ip_cache = addr
                return addr

        # Then prefer common provisioning subnet ranges.
        for prefix in ("192.168.88.", "192.168.1.", "169.254."):
            for addr in addrs:
                if addr.startswith(prefix):
                    self._bind_ip_cache = addr
                    return addr

        self._bind_ip_cache = addrs[0]
        return addrs[0]

    async def _run_command(self, command: str, allow_failure: bool = False) -> str:
        """Return successful output; never expose failed commands or replies."""
        try:
            await self._ensure_ssh()
            result = await self._ssh.run(command, check=False)
        except Exception:
            # Do not chain a transport exception: its message may contain the
            # command or response and reach a job result or formatted traceback.
            raise RuntimeError("MikroTik SSH command could not complete") from None

        stdout = (result.stdout or "").strip()
        if result.exit_status != 0:
            if allow_failure:
                return ""
            raise RuntimeError("MikroTik SSH command failed; device output withheld")
        return stdout

    # ------------------------------------------------------------------
    # Netinstall (flash device in BOOTP mode)
    # ------------------------------------------------------------------

    NETINSTALL_CLI = "/opt/provisioner/tools/netinstall-cli"
    NETINSTALL_TIMEOUT = 300  # 5 minutes
    # netinstall-cli requires the client IP to live in a subnet on the bound
    # interface. Per-port VLAN interfaces only carry 192.168.88.11/32 (port
    # isolation), which fails that check. We add a transient /24 in unused
    # 10.255.<vlan>.0/24 space — derived from the VLAN id so that concurrent
    # Netinstalls on different ports get distinct subnets and don't share a
    # kernel route. No collision with management VLAN's 192.168.88.0/24.
    # Cleared in a finally block so the iface stays clean.
    NETINSTALL_HOST_ADDR_FMT = "10.255.{octet}.11/24"
    NETINSTALL_CLIENT_IP_FMT = "10.255.{octet}.1"

    BOOTSTRAP_USER = "fleet-bootstrap"

    # WiFi driver chipset by model. The netinstall post-boot step (see
    # web/api.py `_run_netinstall`) uses this to pick which driver package to
    # install: hAP ax² / ax³ (arm64) use Qualcomm (wifi-qcom); hAP ax S (arm)
    # uses MediaTek (wifi-mediatek). Architecture alone is ambiguous — arm has
    # both Qualcomm and MediaTek devices — so known MediaTek models are matched
    # by name (case-insensitive substring against the RouterOS-reported model).
    # Unknown WiFi-capable models fall back to Qualcomm (the historical
    # default). Add a (substring, prefix) pair here as new models are tested.
    WIFI_DRIVER_BY_MODEL = (
        ("ax s", "wifi-mediatek"),
    )
    DEFAULT_WIFI_DRIVER = "wifi-qcom"
    # Architectures with no WiFi radio — they need no driver package.
    WIRED_ONLY_ARCHES = ("mipsbe", "mmips", "smips", "ppc", "tile", "x86", "x86_64")

    @classmethod
    def wifi_driver_for_model(
        cls, model: Optional[str], arch: Optional[str]
    ) -> Optional[str]:
        """Return the WiFi driver package prefix for a model, or None if wired-only.

        Returns "wifi-qcom" or "wifi-mediatek" for WiFi-capable models, or None
        for wired-only architectures (which take no post-boot driver package).
        """
        if (arch or "").lower() in cls.WIRED_ONLY_ARCHES:
            return None
        model_lower = (model or "").lower()
        for needle, prefix in cls.WIFI_DRIVER_BY_MODEL:
            if needle in model_lower:
                return prefix
        return cls.DEFAULT_WIFI_DRIVER

    # `-sm <modescript>` (netinstall-cli 7.22+) takes a file path to a
    # RouterScript that runs once on first boot, before the device is
    # network-accessible. The contract path fetches the served Mode script
    # (`fetch_netinstall_mode`) and passes its body through verbatim; this
    # constant is only the fallback for direct handler callers that don't
    # provide one. Sets device-mode=advanced so the served Configure script's
    # scheduler / `/tool/fetch` / `dont-require-permissions=yes` constructs
    # are permitted. Format confirmed against tikoci/netinstall reference
    # implementation (space form; see the contract test on slash-form).
    MODE_SCRIPT_BODY = "/system/device-mode update mode=advanced\n"

    @staticmethod
    def _escape_routeros_string(value: str) -> str:
        """Escape a value for embedding inside a RouterOS double-quoted string.

        Inside `"..."`, RouterOS interprets `$name` as variable substitution
        and `[cmd]` as command substitution, in addition to `\\` and `"` as
        escape characters. A literal value must escape all four.
        """
        return (
            value
            .replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("$", "\\$")
            .replace("[", "\\[")
        )

    @classmethod
    def _netinstall_octet_for_interface(cls, interface: str) -> int:
        """Derive a unique /24 octet (0-255) per VLAN sub-interface.

        eno1.1995 → 1995 → 1995 mod 256 = 203
        Distinct for any two VLAN IDs ≤ 255 apart, which covers all per-port
        VLANs we currently provision.
        """
        if "." not in interface:
            return 5  # legacy fallback for non-VLAN callers
        try:
            vlan = int(interface.rsplit(".", 1)[1])
        except ValueError:
            return 5
        return vlan % 256

    async def netinstall(
        self,
        firmware_paths: List[str],
        interface: str,
        configure_script_body: Optional[str] = None,
        configure_script_path: Optional[str] = None,
        mode_script_body: Optional[str] = None,
        bootstrap_password: Optional[str] = None,
        clean: bool = False,
        on_progress=None,
    ) -> bool:
        """Flash a MikroTik device in BOOTP/Netinstall mode.

        The device must be in Netinstall mode (reset button held during power-on).
        Runs netinstall-cli to flash RouterOS firmware onto the device.

        Args:
            firmware_paths: All RouterOS / extra .npk files to offer. netinstall-cli
                picks the matching arch from the BOOTP request, so pass every latest
                package per package/arch that the contract requires.
            interface: VLAN interface to use (e.g. eth0.1991)
            configure_script_body: Served RouterOS script body to pass to
                netinstall-cli via ``-s``. Preferred contract path.
            configure_script_path: Existing local path to pass to netinstall-cli
                via ``-s``. Used when the caller already materialized the served
                Configure script on disk.
            mode_script_body: Served RouterOS Mode script body to pass to
                netinstall-cli via ``-sm``. Preferred contract path; falls back
                to the local ``MODE_SCRIPT_BODY`` when not provided.
            bootstrap_password: Compatibility fallback for legacy callers that
                do not yet provide a served Configure script. Generates the
                older local bootstrap script; this path is not contract-compliant
                with sixtyops/wifi PR #253.
            on_progress: Optional async callback for progress updates
        """
        if not Path(self.NETINSTALL_CLI).exists():
            logger.error(f"netinstall-cli not found at {self.NETINSTALL_CLI}")
            return False

        if not firmware_paths:
            logger.error("No firmware paths provided to netinstall")
            return False

        missing = [p for p in firmware_paths if not Path(p).exists()]
        if missing:
            logger.error(f"Firmware files not found: {missing}")
            return False

        if configure_script_body is not None and configure_script_path is not None:
            logger.error("Provide either configure_script_body or configure_script_path, not both")
            return False

        octet = self._netinstall_octet_for_interface(interface)
        host_addr = self.NETINSTALL_HOST_ADDR_FMT.format(octet=octet)
        client_ip = self.NETINSTALL_CLIENT_IP_FMT.format(octet=octet)

        cmd = [
            self.NETINSTALL_CLI,
            "-i", interface,
            "-a", client_ip,
            "-c",  # allow concurrent netinstall servers across ports
        ]

        # Debug toggles for hAP ax S WiFi-radio diagnostic.
        # Precedence: USE_E > NO_R > default(-r).
        # -e: empty config (no DefConf, no factory default script). Pairs
        #     cleanly with our -s replacing customized.default.rsc.
        # No flag: keep existing config (preserves prior state).
        # -r (default): apply factory DefConf — conflicts semantically with
        #     -s which replaces default-config. Suspected of leaving radios
        #     unbound on hAP ax S when DefConf's wifi-gen step fails.
        if clean:
            cmd.append("-r")
        elif os.environ.get("MIKROTIK_NETINSTALL_USE_E", "").lower() in ("1", "true", "yes"):
            logger.warning(
                "MIKROTIK_NETINSTALL_USE_E set — using -e (empty config) instead of -r"
            )
            cmd.append("-e")
        elif os.environ.get("MIKROTIK_NETINSTALL_NO_R", "").lower() in ("1", "true", "yes"):
            logger.warning(
                "MIKROTIK_NETINSTALL_NO_R set — omitting -r flag from netinstall-cli"
            )
        else:
            cmd.append("-r")

        # `-sm` requires netinstall-cli 7.22+. Older binaries will reject
        # the flag and abort the run — surface that as a "tool too old"
        # error rather than silently leaving the device in `home` mode
        # (which would break the canonical base-flash downstream).
        modescript_path: Optional[str] = None
        if not clean:
            fd = tempfile.NamedTemporaryFile(
                mode="w", suffix=".rsc", prefix="netinstall-modescript-", delete=False
            )
            fd.write(mode_script_body if mode_script_body is not None else self.MODE_SCRIPT_BODY)
            fd.close()
            modescript_path = fd.name
            cmd.extend(["-sm", modescript_path])

        userscript_path: Optional[str] = None
        generated_userscript_path: Optional[str] = None
        if configure_script_path and not clean:
            userscript_path = configure_script_path
            cmd.extend(["-s", userscript_path])
        elif configure_script_body is not None and not clean:
            fd = tempfile.NamedTemporaryFile(
                mode="w", suffix=".rsc", prefix="netinstall-userscript-", delete=False
            )
            fd.write(configure_script_body)
            fd.close()
            userscript_path = fd.name
            generated_userscript_path = userscript_path
            cmd.extend(["-s", userscript_path])
        elif bootstrap_password and not clean:
            logger.warning(
                "Falling back to legacy inline Netinstall Configure script; "
                "this is not the served-script contract path"
            )
            escaped = self._escape_routeros_string(bootstrap_password)
            # `-s` REPLACES default-config, so we must explicitly bring up
            # the management IP (192.168.88.1) and a bridge over all ether
            # ports, otherwise the device boots with no L3 and the
            # provisioner can't reach it post-flash. The /user/add gets us a
            # login that bypasses RouterOS 7.20+ admin-first-login lockout.
            script_body = (
                ':do {/interface/bridge/remove [find name=bridge-bootstrap]} on-error={}\n'
                '/interface/bridge/add name=bridge-bootstrap comment=netinstall-bootstrap\n'
                ':foreach iface in=[/interface/ethernet/find] do={\n'
                '    :do {/interface/bridge/port/add bridge=bridge-bootstrap interface=$iface} on-error={}\n'
                '}\n'
                ':do {/ip/address/remove [find comment=netinstall-bootstrap]} on-error={}\n'
                '/ip/address/add address=192.168.88.1/24 interface=bridge-bootstrap comment=netinstall-bootstrap\n'
                f':do {{/user/remove [find name="{self.BOOTSTRAP_USER}"]}} on-error={{}}\n'
                f'/user/add name="{self.BOOTSTRAP_USER}" password="{escaped}" group=full\n'
                f':log info "ZTP: {self.BOOTSTRAP_USER} user + bridge-bootstrap created by netinstall user-script"\n'
            )
            fd = tempfile.NamedTemporaryFile(
                mode="w", suffix=".rsc", prefix="netinstall-userscript-", delete=False
            )
            fd.write(script_body)
            fd.close()
            userscript_path = fd.name
            generated_userscript_path = userscript_path
            cmd.extend(["-s", userscript_path])

        cmd.extend(firmware_paths)

        # Redact -s contents from logged cmd; keep paths.
        loggable = " ".join(cmd)
        logger.info(f"Starting Netinstall on {interface}: {loggable}")
        if on_progress:
            await on_progress("netinstall", "running", "Waiting for device in BOOTP mode...")

        addr_added = False
        try:
            addr_added = await self._add_netinstall_addr(interface, host_addr)
            if not addr_added:
                # Subnet check inside netinstall-cli would reject `-a` with a
                # confusing error otherwise; surface the underlying failure.
                logger.error(
                    f"Aborting Netinstall on {interface}: could not assign {host_addr}"
                )
                if on_progress:
                    await on_progress("netinstall", False, "Failed to assign install IP")
                return False

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.NETINSTALL_TIMEOUT
            )

            stdout_text = stdout.decode() if stdout else ""
            stderr_text = stderr.decode() if stderr else ""

            if proc.returncode == 0:
                logger.info(f"Netinstall completed on {interface}: {stdout_text.strip()}")
                if on_progress:
                    await on_progress("netinstall", True, "Firmware flashed successfully")
                return True
            else:
                logger.error(f"Netinstall failed (rc={proc.returncode}): {stderr_text or stdout_text}")
                if on_progress:
                    await on_progress("netinstall", False, stderr_text[:100] or "Unknown error")
                return False

        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            logger.error(f"Netinstall timed out after {self.NETINSTALL_TIMEOUT}s")
            if on_progress:
                await on_progress("netinstall", False, "Timed out waiting for device")
            return False
        except Exception as exc:
            logger.error(f"Netinstall error: {exc}")
            if on_progress:
                await on_progress("netinstall", False, str(exc)[:100])
            return False
        finally:
            if addr_added:
                await self._remove_netinstall_addr(interface, host_addr)
            for path in (generated_userscript_path, modescript_path):
                if path:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass

    async def _add_netinstall_addr(self, interface: str, host_addr: str) -> bool:
        """Add the transient /24 needed by netinstall-cli's subnet check."""
        proc = await asyncio.create_subprocess_exec(
            "ip", "addr", "add", host_addr, "dev", interface,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode == 0:
            return True
        err = stderr.decode().strip()
        if "File exists" in err or "already assigned" in err:
            # Leftover from an aborted prior run; keep it and reuse.
            return True
        logger.error(f"Failed to add {host_addr} to {interface}: {err}")
        return False

    async def _remove_netinstall_addr(self, interface: str, host_addr: str) -> None:
        proc = await asyncio.create_subprocess_exec(
            "ip", "addr", "del", host_addr, "dev", interface,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode != 0:
            logger.warning(
                f"Failed to remove {host_addr} from {interface}: "
                f"{stderr.decode().strip()}"
            )

    # ------------------------------------------------------------------
    # Sequenced extra-package install (post-netinstall)
    # ------------------------------------------------------------------
    #
    # On hAP ax WiFi models, net-installing routeros + the WiFi driver in the
    # same flash leaves /interface/wifi/radio/print empty — the driver loads
    # but the radio chip never binds. Boot log shows `DefConf gen: Unable to
    # find wifi radio data` + a critical "script interrupted" error. Manual
    # `/system upgrade` to the same versions preserves wifi, so it's
    # specifically the simultaneous-install path that breaks radio binding.
    # Forum fix path:
    # https://forum.mikrotik.com/t/hap-ax-lite-no-wifi-in-default-config-solved/172882
    #
    # The WiFi driver package is chipset-specific: Qualcomm models (hAP ax² /
    # ax³, arm64) use `wifi-qcom`; MediaTek models (hAP ax S, arm) use
    # `wifi-mediatek`. The driver is selected per-model in `_run_netinstall`
    # via `wifi_driver_for_model`.
    #
    # The contract Netinstall path now ships the WiFi driver in the flash set
    # (sixtyops/wifi PR #253) and gates registration on
    # `verify_wifi_radios_bound`. These helpers remain as the recovery path if
    # that check fails on affected hardware, and for non-Netinstall flows:
    # SCP-upload the driver `.npk` post-boot and reboot to install onto an
    # already-running OS, then `/system reset-configuration` to trigger a
    # fresh DefConf gen with the driver bound, populating
    # `/interface/wifi/radio`.

    async def install_extra_npk_and_reboot(
        self,
        local_npk_path: str,
        timeout: int = 240,
    ) -> bool:
        """SFTP-upload an .npk to device root and reboot to install it.

        RouterOS auto-installs any .npk it finds at `/` on next boot, then
        removes the file. Used post-netinstall so the package installs onto
        a fully-booted OS rather than during the netinstall first-boot
        sequence (which breaks radio binding on hAP ax hardware).
        """
        await self._ensure_ssh()
        npk_name = Path(local_npk_path).name
        pkg_prefix = npk_name.split("-")[0].lower()  # e.g. "wifi-qcom" or "routeros"

        try:
            async with self._ssh.start_sftp_client() as sftp:
                await sftp.put(local_npk_path, npk_name)
            logger.info(f"Uploaded {npk_name} to {self.ip} for next-boot install")
        except Exception as exc:
            logger.error(f"SFTP upload of {npk_name} failed: {exc}")
            return False

        # Reboot — SSH session will drop mid-command, which is expected.
        try:
            await self._ssh.run("/system reboot", timeout=4, check=False)
        except Exception:
            pass
        try:
            await self.disconnect()
        except Exception:
            pass

        # Let the device begin shutdown before we start polling.
        await asyncio.sleep(10)

        if not await self.wait_for_reboot(timeout=timeout):
            logger.error(
                f"{self.ip} did not come back online after {npk_name} install reboot"
            )
            return False

        if not await self.connect():
            logger.error(
                f"Could not reconnect after {npk_name} install: {self.login_error}"
            )
            return False

        # Confirm the package now appears installed.
        result = await self._ssh.run(
            "/system package print", timeout=10, check=False
        )
        if pkg_prefix not in (result.stdout or "").lower():
            logger.error(
                f"After install reboot, package matching '{pkg_prefix}' "
                f"not found in /system package print on {self.ip}"
            )
            return False

        logger.info(f"{pkg_prefix} now installed on {self.ip}")
        return True

    async def factory_reset_and_reconnect(
        self,
        timeout: int = 240,
    ) -> bool:
        """Issue `/system reset-configuration` and wait for SSH back.

        After reset, RouterOS re-runs the customized.default.rsc that
        netinstall-cli's `-s` flag installed — which rebuilds
        bridge-bootstrap + the fleet-bootstrap user — and the wifi-qcom
        DefConf gen runs fresh with radios now bound, populating
        `/interface/wifi/radio`. Used right after `install_extra_npk_and_reboot`.
        """
        await self._ensure_ssh()

        try:
            await self._ssh.run(
                "/system reset-configuration skip-backup=yes",
                timeout=4,
                check=False,
            )
        except Exception:
            pass
        try:
            await self.disconnect()
        except Exception:
            pass

        # Reset-configuration is more involved than a plain reboot (full
        # storage reset + script replay). Allow extra settle time.
        await asyncio.sleep(15)

        if not await self.wait_for_reboot(timeout=timeout):
            logger.error(
                f"{self.ip} did not come back online after /system reset-configuration"
            )
            return False

        if not await self.connect():
            logger.error(
                f"Could not reconnect after reset-configuration: {self.login_error}"
            )
            return False

        logger.info(
            f"Reset-configuration completed on {self.ip}; "
            f"reconnected as {self.credentials.get('username')}"
        )
        return True

    # ------------------------------------------------------------------
    # ZTP base-flash (fetch canonical script + verify post-import note)
    # ------------------------------------------------------------------
    #
    # The provisioner does NOT author a base-flash. The canonical script
    # lives at GET <ztp_api_url>/ztp/mikrotik/base-flash.rsc on the wifi
    # service and owns phone-home, schedulers, default-configuration
    # recovery, and role self-detection. Our job is fetch -> prepend the
    # per-device :local parameters -> /import -> verify -> register.

    NETINSTALL_BOOTSTRAP_PATH = "/ztp/mikrotik/netinstall-bootstrap.rsc"
    NETINSTALL_MODE_PATH = "/ztp/mikrotik/netinstall-mode.rsc"
    PROVISIONING_CREDENTIALS_PATH = "/ztp/mikrotik/provisioning-credentials"
    BASE_FLASH_PATH = "/ztp/mikrotik/base-flash.rsc"
    # The base-flash stamp is `base_flash_version=universal-vN`. The server
    # bumps N on every material base-flash change, and its contract is that
    # ANY universal-vN at or above the recovery floor is compliant — the stamp
    # only identifies *which* base-flash a unit carries. So we accept N >= floor
    # rather than an exact version (exact match rejected newer units, e.g. a v2
    # device against a v1 provisioner). BASE_FLASH_VERSION is the floor label,
    # also used as the registration fallback when the real stamp is unknown.
    BASE_FLASH_VERSION = "universal-v1"
    BASE_FLASH_MIN_VERSION = 1
    _BASE_FLASH_VERSION_RE = re.compile(r"base_flash_version=universal-v(\d+)")
    BASE_FLASH_FETCH_TIMEOUT = 15  # seconds

    @classmethod
    def _parse_base_flash_version(cls, note: Optional[str]) -> Optional[int]:
        """Return N from a `base_flash_version=universal-vN` marker, else None."""
        match = cls._BASE_FLASH_VERSION_RE.search(note or "")
        return int(match.group(1)) if match else None

    @staticmethod
    async def fetch_base_flash(ztp_api_url: str) -> str:
        """Fetch the canonical base-flash.rsc from the wifi-api.

        Per contract: plain-text RouterScript, no auth, no secrets. Fetched
        per install so version drift is impossible — no caching.
        """
        url = ztp_api_url.rstrip("/") + MikrotikHandler.BASE_FLASH_PATH
        timeout = aiohttp.ClientTimeout(total=MikrotikHandler.BASE_FLASH_FETCH_TIMEOUT)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(
                        f"base-flash fetch {url} returned {resp.status}: {body[:200]}"
                    )
                return await resp.text()

    @staticmethod
    async def fetch_netinstall_bootstrap(ztp_api_url: str, api_key: Optional[str]) -> str:
        """Fetch the served Netinstall Configure script from the wifi-api.

        Per contract this endpoint is API-key gated because it includes the
        substituted fleet secrets that become the device's persisted default
        configuration on every factory reset.
        """
        url = ztp_api_url.rstrip("/") + MikrotikHandler.NETINSTALL_BOOTSTRAP_PATH
        headers = {}
        if api_key:
            headers["X-API-Key"] = api_key

        timeout = aiohttp.ClientTimeout(total=MikrotikHandler.BASE_FLASH_FETCH_TIMEOUT)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(
                        f"netinstall bootstrap fetch {url} returned {resp.status}: {body[:200]}"
                    )
                return await resp.text()

    @staticmethod
    async def fetch_netinstall_mode(ztp_api_url: str) -> str:
        """Fetch the served Netinstall Mode script from the wifi-api.

        Per contract this endpoint is ungated — the Mode script is a single
        static device-mode command with no secrets and no host to rewrite.
        The backend owns the script content; the provisioner must not author
        its own.
        """
        url = ztp_api_url.rstrip("/") + MikrotikHandler.NETINSTALL_MODE_PATH
        timeout = aiohttp.ClientTimeout(total=MikrotikHandler.BASE_FLASH_FETCH_TIMEOUT)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(
                        f"netinstall mode-script fetch {url} returned "
                        f"{resp.status}: {body[:200]}"
                    )
                return await resp.text()

    @staticmethod
    async def fetch_provisioning_credentials(
        ztp_api_url: str, api_key: Optional[str]
    ) -> Dict[str, str]:
        """Fetch the canonical fleet credentials from the wifi-api.

        JSON out: ``bootstrap_password``, ``onboarding_ssid``,
        ``onboarding_passphrase``. The served Configure script embeds the
        backend's stored ``bootstrap_password``, so the post-flash SSH login
        must use this value — a locally-configured password can drift from it.
        """
        url = ztp_api_url.rstrip("/") + MikrotikHandler.PROVISIONING_CREDENTIALS_PATH
        headers = {}
        if api_key:
            headers["X-API-Key"] = api_key

        timeout = aiohttp.ClientTimeout(total=MikrotikHandler.BASE_FLASH_FETCH_TIMEOUT)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(
                        f"provisioning-credentials fetch {url} returned "
                        f"{resp.status}: {body[:200]}"
                    )
                return await resp.json(content_type=None)

    @staticmethod
    def build_import_script(
        serial: str,
        bootstrap_pass: str,
        base_flash_body: str,
        onboarding_pass: Optional[str] = None,
    ) -> str:
        """Prepend per-device `:local` declarations to the canonical script.

        The canonical script consumes `$serial`, `$bootstrapPass`, and
        `$onboardingPass`. Per contract, onboarding-pass defaults to the
        bootstrap pass.
        """
        bp = MikrotikHandler._escape_routeros_string(bootstrap_pass)
        op = MikrotikHandler._escape_routeros_string(onboarding_pass or bootstrap_pass)
        ser = MikrotikHandler._escape_routeros_string(serial)
        prelude = (
            f':local serial "{ser}"\n'
            f':local bootstrapPass "{bp}"\n'
            f':local onboardingPass "{op}"\n'
        )
        return prelude + base_flash_body

    async def verify_base_flash_applied(self) -> bool:
        """Verify post-import that the canonical base-flash actually ran.

        Reads `/system/note` and checks for a
        `base_flash_version=universal-vN` marker at or above the recovery floor
        (`BASE_FLASH_MIN_VERSION`). Per contract any compliant universal-vN is
        accepted; an older version (or no marker) means the script did not run
        cleanly and registration must be skipped. Records the detected version
        on `self.base_flash_version_detected` so registration can report it.
        """
        note = await self._run_command(
            ":put [/system/note/get note]", allow_failure=True
        )
        version = self._parse_base_flash_version(note)
        if version is None or version < self.BASE_FLASH_MIN_VERSION:
            return False
        self.base_flash_version_detected = f"universal-v{version}"
        return True

    async def wait_for_base_flash_applied(
        self, timeout: float = 360.0, interval: float = 2.0
    ) -> bool:
        """Wait for RouterOS to finish applying the imported base-flash script.

        On RouterOS 7.22, `/import file-name=...` can return before all
        imported commands are visible to follow-up SSH reads. Polling the note
        marker avoids falsely failing a device that is still applying the
        script. hAP ax S units have taken more than four minutes to expose the
        marker after import, so keep this window comfortably above that.
        """
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            if await self.verify_base_flash_applied():
                return True
            if asyncio.get_running_loop().time() >= deadline:
                return False
            await asyncio.sleep(interval)

    async def verify_ztp_ready(self, expected_serial: str) -> tuple[bool, str]:
        """Verify the post-Netinstall device can phone home after handoff.

        The note marker proves the script reached the end. These checks prove
        the RouterOS features and artifacts required for first internet
        contact are present before we register the device as provisioned.
        """
        mode_output = await self._run_command(
            "/system/device-mode/print", allow_failure=True
        )
        device_mode = self._parse_kv_output(mode_output)
        fetch = device_mode.get("fetch", "").lower()
        scheduler = device_mode.get("scheduler", "").lower()
        mode = device_mode.get("mode", "").lower() or "unknown"

        # The contract requires mode=advanced itself, not just the fetch /
        # scheduler flags: `home` also blocks /system/routerboard/upgrade and
        # ROMON, which fielded routers depend on (managed-wifi.md).
        if mode != "advanced" or fetch != "yes" or scheduler != "yes":
            return (
                False,
                "device-mode blocks ZTP: mode=%s fetch=%s scheduler=%s"
                % (mode, fetch or "unknown", scheduler or "unknown"),
            )

        note = await self._run_command(
            ":put [/system/note/get note]", allow_failure=True
        )
        version = self._parse_base_flash_version(note)
        if version is None or version < self.BASE_FLASH_MIN_VERSION:
            return (
                False,
                f"missing base_flash_version marker "
                f">= universal-v{self.BASE_FLASH_MIN_VERSION}",
            )

        identity = (
            await self._run_command(
                ":put [/system/identity/get name]", allow_failure=True
            )
        ).strip()
        allowed_prefixes = ("fleet-init-", "fleet-gw-", "fleet-ext-", "fleet-rtr-")
        if not identity.startswith(allowed_prefixes) or expected_serial not in identity:
            return False, f"unexpected identity after base-flash: {identity or 'empty'}"

        phone_home_count = await self._run_count(
            "/system/script/find name=phone-home"
        )
        if phone_home_count < 1:
            return False, "missing phone-home script"

        boot_scheduler_count = await self._run_count(
            "/system/scheduler/find name=phone-home-boot"
        )
        adaptive_scheduler_count = await self._run_count(
            "/system/scheduler/find name=phone-home-adaptive"
        )
        if boot_scheduler_count < 1 or adaptive_scheduler_count < 1:
            return False, "missing phone-home scheduler"

        dhcp_probe_count = await self._run_count(
            "/ip/dhcp-client/find comment=th-wan-probe"
        )
        if dhcp_probe_count < 1:
            return False, "missing WAN DHCP probe clients"

        return True, "ZTP-ready: device-mode, phone-home, schedulers, WAN probes verified"

    async def verify_wifi_radios_bound(self) -> bool:
        """Verify the WiFi driver actually bound the radio chip.

        Netinstalling routeros + the WiFi driver in one flash has left
        `/interface/wifi` empty on hAP ax hardware (driver loads, radio never
        binds — see the sequenced-install notes above). The contract runbook's
        pass criterion is a non-empty `/interface/wifi`, so wifi-capable
        models must not register without it.
        """
        count = await self._run_count("/interface/wifi/find")
        return count >= 1

    async def get_phone_home_url(self) -> Optional[str]:
        """Parse the backend URL baked into the installed phone-home script.

        Contract rule 4: the bench host (not the device — it has no internet
        path by design) verifies the URL the Configure script actually baked
        into *this* flash points at the right, live backend. Stops at
        RouterScript variable interpolation (`$var`), quotes, and whitespace
        so only the literal prefix is returned.
        """
        source = await self._run_command(
            ":put [/system/script/get phone-home source]", allow_failure=True
        )
        match = re.search(r"https?://[^\s\"'$)\\]+", source or "")
        return match.group(0) if match else None

    async def _run_count(self, routeros_find_command: str) -> int:
        """Run a RouterOS find expression and return the result count."""
        output = await self._run_command(
            f":put [:len [{routeros_find_command}]]", allow_failure=True
        )
        try:
            return int((output or "0").strip())
        except ValueError:
            return 0

    @staticmethod
    def _parse_kv_output(output: str) -> Dict[str, str]:
        """Parse RouterOS print/as-value output into a key/value map."""
        parsed: Dict[str, str] = {}
        if not output:
            return parsed

        for key, value in re.findall(r"([A-Za-z0-9_-]+)=((?:\"[^\"]*\")|(?:\S+))", output):
            parsed[key] = value.strip("\"")

        # Fallback for classic `key: value` output.
        for line in output.splitlines():
            if ":" in line and "=" not in line:
                key, value = line.split(":", 1)
                parsed[key.strip().replace(" ", "-")] = value.strip()

        return parsed
