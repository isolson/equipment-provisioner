"""Cambium ePMP device handler."""

import asyncio
import copy
import json
import logging
import os
import re
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import aiohttp

from ..field_ownership import (
    MODE_ROLES,
    Owner,
    OwnershipContract,
    classify,
    expected_values as ownership_expected_values,
)
from .base import UNVERIFIED, BaseHandler, DeviceInfo

logger = logging.getLogger(__name__)


class CambiumHandler(BaseHandler):
    """Handler for Cambium ePMP and PMP devices.

    Supports ePMP 1000/2000/3000/Force series via web API.
    The ePMP web interface uses a combination of CGI endpoints and
    JSON API calls depending on firmware version.
    """

    required_baseline_mode = "sm"
    requires_ptp_settings = True
    #: Every supported Cambium model maps to a family tree. A model with no
    #: family baseline fails closed instead of picking an arbitrary file
    #: (the vendor root holds AP/PTP mode templates, never an SM baseline).
    allows_arbitrary_template_fallback = False

    #: Fleet policy that the SM baseline writes and verifies. Every value
    #: traces to historical fixtures and dated operator policy corrections
    #: under ``bench-evidence/cambium``
    #: (see ``tests/test_cambium_evidence.py``). Change a value there first.
    SM_FLEET_POLICY = {
        # Dated policy witness: cambium/policy-correction-2026-09-11.json.
        # Authentication mask is inverted: 5 disables open + EAP-TTLS.
        "wirelessSecurityMethod": "5",
        "wirelessInterfaceEncryption": "2",
        "mgmtVLANVP": "0",
        "crashReporterEnable": "0",
        "networkMode": "2",
        "mgmtVLANEnable": "1",
        "mgmtVLANVID": "12",
        "mgmtIFEnable": "0",
        "networkBridgeIPAddressMode": "2",
        "mgmtIFIPAddressMode": "2",
        "systemNtpServerIPMode": "1",
        "systemNtpServerPrimaryIP": "time.google.com",
        "systemNtpServerSecondaryIP": "time.cloudflare.com",
        "syslogServerIPFirst": "100.126.15.28",
        "syslogServerPortFirst": "514",
        "syslogServerTypeFirst": "1",
        "syslogServerLogCLISH": "1",
        "syslogServerLogDA": "1",
        "syslogServerLogMask": "31",
        "syslogServerLogToWeb": "0",
        "cambiumDeviceAgentCNSURL": "cnmaestro.infra.treehouse.mn",
        "cambiumDeviceAgentEnable": "1",
        "cambiumDeviceAgentMGMTRoutingEnable": "0",
        "cambiumDeviceAgentZeroTouchEnable": "1",
        "snmpProtocolVersion": "1",
        "snmpRemoteAccess": "1",
        "cambiumSSHServerEnable": "1",
        "cambiumTelnetServerEnable": "0",
        "wirelessDeviceCountryCode": "US",
    }

    #: The three fields that define the SM radio role. Every verified SM
    #: export (4518, 4616, 4625, Force 300-25) carries these values; every AP
    #: export carries 1 / 0 / 1 and PTP carries protocol mode 3.
    SM_ROLE_VALUES = {
        "wirelessInterfaceMode": "2",
        "wirelessInterfacePTPMode": "1",
        "wirelessInterfaceProtocolMode": "1",
    }

    #: Field ownership contract (``docs/PROVISIONING_NORTH_STAR.md``).
    #: Anything not listed is a device default: never written, never verified
    #: as an exact value. Secret-shaped keys are secrets by regex.
    FIELD_OWNERSHIP = OwnershipContract.from_dotted(
        dict(
            [(key, Owner.FLEET_POLICY) for key in SM_FLEET_POLICY]
            + [(key, Owner.ROLE) for key in SM_ROLE_VALUES]
            + [("wirelessInterfaceScanFrequencyBandwidth", Owner.FLEET_POLICY)]
            # Enable only together with its password in the account secret path.
            + [("installer_user_enabled", Owner.SECRET)]
            + [
                (key, Owner.DEVICE_DEFAULT)
                for key in (
                    # Hardware and radio defaults the device owns.
                    "cambiumGPSConfigPrioritizeUSB",
                    "cambiumGPSConfigResetTimeout",
                    "systemConfigMinAntGain",
                    "wirelessInterfaceTDDAntennaGain",
                    "wirelessInterface2PTPMode",
                    "systemConfigPreheatStopTemp",
                    "systemConfigPreheatStopTimeout",
                    # Unit identity and captured addresses. Never copied.
                    "systemConfigSerialNumber",
                    "systemConfigMacAddress",
                    "cambiumDeviceSerialNumber",
                    "cambiumDeviceMacAddress",
                    "cambiumCNSDeviceAgentID",
                    "networkBridgeIPAddr",
                    "networkBridgeGatewayIP",
                    "networkBridgeDNSIPAddrPrimary",
                    "networkBridgeDNSIPAddrSecondary",
                    "networkBridgeIPv6Addr",
                    "networkBridgeIPv6Gateway",
                    "networkBridgeIPv6AddressMode",
                    "networkBridgeNetmask",
                    "mgmtIFGateway",
                    "mgmtIFNetmask",
                    "mgmtIFIPv6AddressMode",
                    "mgmtIFVLAN",
                    "networkLanDefaultIP",
                    "networkLanIPAddr",
                    "networkLanIPAddressMode",
                    "networkLanIPv6Addr",
                    "networkLanIPv6AddressMode",
                    "networkWanGatewayIP",
                    "networkWanIPAddr",
                    "networkWanIPAddressMode",
                    "networkWanIPv6Addr",
                    "networkWanIPv6AddressMode",
                    "networkWanIPv6LocalInterfaceId",
                    "networkWanNetmask",
                    "networkLanNetmask",
                    "watchdogTargetIPAddress",
                )
            ]
            + [
                (key, Owner.MODE_ACTION)
                for key in (
                    # Site identity written by the AP/PTP workflow. The
                    # standard SM run writes only the model-derived device
                    # name (``_with_sm_policy``), never a template value.
                    "wirelessInterfaceSSID",
                    "snmpSystemName",
                    "systemConfigDeviceName",
                    "cambiumDeviceNameLoginDisplay",
                    "snmpSystemDescription",
                    "snmpSystemLocation",
                    "snmpSystemContact",
                    "sysLocation",
                    # RF and link settings selected per deployment.
                    "centerFrequency",
                    "centerFrequency2",
                    "asymBwPrimaryFreq",
                    "wirelessInterfaceTXPower",
                    "wirelessInterfaceTDDFrameSize",
                    "wirelessInterfaceTDDRatio",
                    "wirelessInterfaceRateMaxMCS",
                    "prefferedAPTable",
                )
            ]
            + [
                (key, Owner.SECRET)
                for key in (
                    "admin_password",
                    "snmpReadOnlyCommunity",
                    "snmpReadWriteCommunity",
                    "wirelessInterfaceEncryptionKey",
                    "cambiumSysAccountsTable",
                    "snmpv3UsersTable",
                    "wirelessRadiusServerTable",
                )
            ]
        ),
        role_fields={
            "ePMP-4K": {"SM": tuple(SM_ROLE_VALUES)},
            "ePMP-3K": {"SM": tuple(SM_ROLE_VALUES)},
        },
        root="device_props",
    )
    _DYNAMIC_FIELD_RE = re.compile(
        r"(?:ip|addr|gateway|hostname|name|ssid|frequency|serial|mac|identity|location)",
        re.IGNORECASE,
    )

    @classmethod
    def is_full_config_export(cls, config: Any) -> bool:
        """Return whether *config* is a native Cambium field export."""
        return bool(
            isinstance(config, dict)
            and isinstance(config.get("device_props"), dict)
            and isinstance(config.get("template_props"), dict)
        )

    @classmethod
    def _contains_secret_value(cls, value: Any) -> bool:
        if isinstance(value, dict):
            for key, child in value.items():
                if cls.FIELD_OWNERSHIP.secret_re.search(str(key)) and child not in (
                    None, "", [], {}
                ):
                    return True
                if cls._contains_secret_value(child):
                    return True
        elif isinstance(value, list):
            return any(cls._contains_secret_value(child) for child in value)
        return False

    @classmethod
    def field_export_metadata(cls, config: Dict[str, Any]) -> Dict[str, Any]:
        """Return safe metadata for an uploaded native export.

        This method returns field names and counts only.  It never returns a
        credential, PSK, token, address, or other field value.
        """
        props = config.get("device_props", {})
        template_props = config.get("template_props", {})
        property_count = len(props) if isinstance(props, dict) else 0
        if isinstance(template_props, dict):
            property_count += len(template_props)
        firmware_version = None
        for source in (props, template_props):
            if not isinstance(source, dict):
                continue
            for key in (
                "firmwareVersion",
                "softwareVersion",
                "version",
                "cambiumCurrentuImageVersion",
                "cambiumCurrentuImageIVersion",
            ):
                value = source.get(key)
                if isinstance(value, (str, int, float)) and str(value).strip():
                    firmware_version = str(value)
                    break
            if firmware_version:
                break
        dynamic_fields = tuple(
            sorted(key for key in props if cls._DYNAMIC_FIELD_RE.search(str(key)))
        ) if isinstance(props, dict) else ()
        return {
            "export_type": "cambium_native_field_export",
            "firmware_version": firmware_version,
            "property_count": property_count,
            "secret_present": cls._contains_secret_value(config),
            "dynamic_fields": list(dynamic_fields),
        }

    @classmethod
    def normalize_field_export(cls, config: Dict[str, Any], role: str) -> Dict[str, Any]:
        """Reduce a native export to the fields the contract lets a profile own.

        Only ``fleet_policy`` and ``role`` fields survive (``mode_action``
        fields too for AP and PTP roles). Secrets, device defaults, captured
        identity, and addresses are dropped. The fleet policy values are then
        asserted. An export whose radio role does not match *role* is
        refused, so an AP export can never become an SM baseline.
        """
        if not cls.is_full_config_export(config):
            raise ValueError("Cambium field export must contain device_props and template_props")
        props = config["device_props"]
        role_key = role.upper()
        if role_key == "SM":
            for key, value in cls.SM_ROLE_VALUES.items():
                if str(props.get(key, "")).strip() != value:
                    raise ValueError(
                        "Cambium export is not an SM export: %s does not match the SM role" % key
                    )
        wanted = {Owner.FLEET_POLICY, Owner.ROLE}
        if role_key in MODE_ROLES:
            wanted.add(Owner.MODE_ACTION)
        kept = {
            key: copy.deepcopy(value)
            for key, value in props.items()
            if classify(cls.FIELD_OWNERSHIP, (key,)) in wanted
        }
        kept.update(cls.SM_FLEET_POLICY)
        return {
            "template_props": copy.deepcopy(config["template_props"]),
            "device_props": kept,
        }

    def _with_sm_scan_policy(self, props: Dict[str, Any]) -> Dict[str, Any]:
        """Select standard SM scan widths by hardware, independently of AP width.

        Captured Cambium UI bit values: 20=1, 40=2, 80=16, 160=32.
        The 4518 and 46xx share a template family but require different masks.
        Explicit AP/PTP mode operations retain their chosen radio settings.
        """
        result = copy.deepcopy(props)
        if any(str(props.get(key, "")).strip() != value
               for key, value in self.SM_ROLE_VALUES.items()):
            return result
        model = self._device_info.model if self._device_info else ""
        model = str(model or "").lower()
        if re.search(r"\b46\d{2}[a-z]?(?:\b|[- ])", model):
            mask = "51"
        elif re.search(r"\b4518\b|\b(?:force|epmp)[ -]+300(?:\b|-)", model):
            mask = "19"
        else:
            return result
        result["wirelessInterfaceScanFrequencyBandwidth"] = mask
        return result

    #: Detected model names that are safe to write as a device name. Unknown
    #: SKU placeholders ("ePMP AX (SKU 53999)") are refused.
    _MODEL_DEVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .-]*\d[A-Za-z0-9 .-]*$")

    @classmethod
    def sm_device_name_for_model(cls, model: Optional[str]) -> Optional[str]:
        """Return the standard SM device name for *model* ("ePMP 4616" -> "ePMP-4616")."""
        model = str(model or "").strip()
        if not cls._MODEL_DEVICE_NAME_RE.match(model):
            return None
        return re.sub(r"\s+", "-", model)

    def _with_sm_policy(self, props: Dict[str, Any]) -> Dict[str, Any]:
        """Apply the standard SM scan policy and model-derived device name.

        A unit can arrive carrying another model's name (a 4616 named
        "4518"), which misleads installers. The standard SM run names the
        unit after its detected model. AP and PTP mode operations and partial
        updates keep the names they carry.
        """
        result = self._with_sm_scan_policy(props)
        if any(str(props.get(key, "")).strip() != value
               for key, value in self.SM_ROLE_VALUES.items()):
            return result
        name = self.sm_device_name_for_model(
            self._device_info.model if self._device_info else None
        )
        if name:
            result["systemConfigDeviceName"] = name
            result["snmpSystemName"] = name
        return result

    @classmethod
    def is_connectorized_model(cls, model: Optional[str]) -> bool:
        """Return whether a model accepts the connectorized gain setting."""
        model_key = (model or "").lower().replace("cambium ", "").strip()
        return "4600c" in model_key or "connectorized" in model_key

    #: Running firmware from which the explicit upload/upgrade/status
    #: endpoints (``upload_sw_image_local``, ``upgrade_sw_image_local``,
    #: ``get_upgrade_status``) are known to exist. Older firmware answered 404
    #: and uses ``local_upload_image``.
    EXPLICIT_UPGRADE_MIN_FIRMWARE = (5, 11)

    def _running_firmware_uses_explicit_upgrade(self) -> bool:
        version = self._device_info.firmware_version if self._device_info else None
        match = re.match(r"\s*v?(\d+)\.(\d+)", str(version or ""))
        if not match:
            # Unknown firmware: the second pass runs on freshly flashed
            # firmware, which is current; the first pass is unknown.
            return False
        return (int(match.group(1)), int(match.group(2))) >= self.EXPLICIT_UPGRADE_MIN_FIRMWARE

    async def apply_antenna_gain(
        self, gain_db: Optional[int] = None, model: Optional[str] = None
    ) -> bool:
        """Apply connectorized gain during explicit AP/PTP/custom setup.

        Standard SM provisioning never writes gain.  This hook runs only after
        an operator selects a post-provisioning mode, and only a connectorized
        radio accepts a value.  Integrated radios are never written.
        """
        selected_model = model or (self._device_info.model if self._device_info else None)
        if not self.is_connectorized_model(selected_model):
            # Integrated radios: the hardware owns the gain (device default).
            return True
        if gain_db is None:
            logger.error("Connectorized Cambium radio requires an explicit antenna gain")
            return False
        effective_gain = gain_db
        try:
            effective_gain = int(effective_gain)
        except (TypeError, ValueError):
            logger.error("Invalid Cambium antenna gain")
            return False
        if effective_gain <= 0 or effective_gain > 100:
            logger.error("Invalid Cambium antenna gain range")
            return False
        return await self._apply_config_settings_curl({
            "wirelessInterfaceTDDAntennaGain": str(effective_gain),
        })

    @classmethod
    def qualified_post_provision_modes_for_model(
        cls, model: Optional[str] = None
    ) -> Tuple[str, ...]:
        """Expose PTP for models in an explicitly certified family."""
        modes = tuple(cls.qualified_post_provision_modes)
        from ..vendor_registry import config_family_for_model

        family = config_family_for_model("cambium", model)
        if (
            "ptp" not in modes
            and family is not None
            and "PTP" in family.roles
            and family.ptp_compatible_families
        ):
            return modes + ("ptp",)
        return modes

    @classmethod
    def generate_ptp_settings(
        cls,
        config: Dict[str, Any],
        side: str,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Require the native radio settings needed for a Cambium PTP link.

        The protected PTP profile supplies the hardware-specific values. The
        shared mode workflow only injects the generated link identity; it
        must never invent Cambium RF or master/slave values.
        """
        if side not in ("a", "b"):
            raise ValueError("Cambium PTP settings require side 'a' or 'b'")
        props = config.get("device_props") if isinstance(config, dict) else None
        if not isinstance(props, dict):
            props = config if isinstance(config, dict) else {}

        required = (
            "wirelessInterfaceMode",
            "wirelessInterfacePTPMode",
            "wirelessInterfaceProtocolMode",
            "wirelessInterfaceTDDFrameSize",
            "wirelessInterfaceTDDRatio",
            "centerFrequency",
        )
        missing = [
            key for key in required
            if props.get(key) in (None, "")
        ]
        if missing:
            raise ValueError(
                "Cambium PTP settings profile is missing: " + ", ".join(missing)
            )

        def integer_value(key: str) -> Optional[int]:
            value = props.get(key)
            try:
                if isinstance(value, bool):
                    return None
                return int(str(value).strip())
            except (TypeError, ValueError):
                return None

        expected_mode = 1 if side == "a" else 2
        mode = integer_value("wirelessInterfaceMode")
        if mode != expected_mode:
            raise ValueError(
                "Cambium PTP settings profile must use wirelessInterfaceMode "
                f"{expected_mode} for side {side}"
            )
        if integer_value("wirelessInterfacePTPMode") not in (1, 2):
            raise ValueError(
                "Cambium PTP settings profile must enable a PTP mode"
            )
        if integer_value("wirelessInterfaceProtocolMode") != 3:
            raise ValueError(
                "Cambium PTP settings profile must use protocol mode 3"
            )
        frame_size = integer_value("wirelessInterfaceTDDFrameSize")
        if frame_size is None or frame_size <= 0:
            raise ValueError(
                "Cambium PTP settings profile must use a positive TDD frame size"
            )
        if integer_value("wirelessInterfaceTDDRatio") not in (1, 2, 3, 4):
            raise ValueError(
                "Cambium PTP settings profile must use a valid TDD ratio"
            )
        center_frequency = integer_value("centerFrequency")
        if center_frequency is None or center_frequency <= 0:
            raise ValueError(
                "Cambium PTP settings profile must use a positive center frequency"
            )

        # On the SM side, Cambium registers against the SSID in the preferred
        # AP table. The top-level wirelessInterfaceSSID field is an AP field
        # and does not update that table. Keep the profile's security key and
        # other radio settings, but point its first preferred AP entry at the
        # generated link identity.
        if side == "b":
            preferred = props.get("prefferedAPTable")
            if isinstance(preferred, list):
                entries = preferred
            elif isinstance(preferred, dict):
                entries = list(preferred.values())
            else:
                entries = []
            ssid = props.get("wirelessInterfaceSSID")
            if not ssid:
                raise ValueError(
                    "Cambium PTP settings profile requires an SM SSID"
                )
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if "prefferedListTableEntrySSID" in entry:
                    entry["prefferedListTableEntrySSID"] = ssid
                    break
            else:
                raise ValueError(
                    "Cambium PTP settings profile requires a preferred AP entry"
                )
        return config

    # Model to firmware filename pattern mapping
    MODEL_FIRMWARE_PATTERNS = {
        # ePMP AX series (WiFi 6) - uses ePMP-AX firmware
        "epmp 4518": ["epmp-ax", "epmp_ax"],
        "epmp 4525": ["epmp-ax", "epmp_ax"],
        "epmp 4600": ["epmp-ax", "epmp_ax"],
        "epmp 4600c": ["epmp-ax", "epmp_ax"],
        "epmp 4616": ["epmp-ax", "epmp_ax"],
        "epmp 4625": ["epmp-ax", "epmp_ax"],
        # Force 300 series - uses ePMP-AC firmware
        "force 300-25": ["epmp-ac", "epmp_ac", "force300", "force-300"],
        "force 300-19": ["epmp-ac", "epmp_ac", "force300", "force-300"],
        "force 300-16": ["epmp-ac", "epmp_ac", "force300", "force-300"],
        "force 300-13": ["epmp-ac", "epmp_ac", "force300", "force-300"],
        "force 300 csm": ["epmp-ac", "epmp_ac", "force300", "force-300"],
    }

    # Default credentials (tried first)
    DEFAULT_CREDENTIALS = {"username": "admin", "password": "admin"}

    # API endpoints - ePMP uses multiple patterns depending on firmware
    CGI_ENDPOINTS = {
        "login": "/cgi-bin/luci",
        "status": "/cgi-bin/status.cgi",
        "config": "/cgi-bin/config.cgi",
        "firmware": "/cgi-bin/firmware.cgi",
        "reboot": "/cgi-bin/reboot.cgi",
        "backup": "/cgi-bin/backup.cgi",
    }

    API_ENDPOINTS = {
        "login": "/api/auth/login",
        "logout": "/api/auth/logout",
        "status": "/api/status",
        "system": "/api/system/info",
        "config": "/api/config",
        "config_get": "/api/config/get",
        "config_set": "/api/config/set",
        "firmware": "/api/firmware/upload",
        "firmware_status": "/api/firmware/status",
        "firmware_upgrade": "/api/firmware/upgrade",
        "reboot": "/api/system/reboot",
        "backup": "/api/config/backup",
        "restore": "/api/config/restore",
    }

    def __init__(self, ip: str, credentials: Dict[str, str], interface: Optional[str] = None,
                 alternate_credentials: list = None):
        super().__init__(ip, credentials, interface)
        self._deployment_password = credentials.get("password", "")
        for key in ("snmp_write_community", "installer_password"):
            if credentials.get(key):
                self._secret_values[key] = credentials[key]
        self._alternate_credentials = alternate_credentials or []
        self._session: Optional[aiohttp.ClientSession] = None
        self._auth_token: Optional[str] = None
        self._session_cookie: Optional[str] = None
        self._stok: Optional[str] = None  # Session token from CGI login
        self._cookie_file: Optional[str] = None  # Path to cookie file for curl requests
        self._base_url = f"https://{ip}"
        self._api_version: Optional[str] = None
        self._use_cgi = False  # Fall back to CGI for older firmware
        self._account_locked_until: Optional[float] = None  # Track account lockout
        self.login_error: Optional[str] = None  # Human-readable login error for UI
        self._credentials_confirmed: bool = False  # True after successful login (for reconnect)
        self._password_change_required: bool = False  # Device requires password change on first login
        self._last_applied_config: Optional[Dict[str, Any]] = None  # Flat keys applied via set_param/import

    @property
    def device_type(self) -> str:
        return "cambium"

    @property
    def supports_dual_bank(self) -> bool:
        return True

    @property
    def supports_password_change(self) -> bool:
        return True

    @property
    def firmware_reboot_timeout(self) -> int:
        """ePMP-AX (WiFi 6) models write the new image to flash and run a
        first-boot init that can exceed 3 minutes on a major version jump
        (e.g. 5.3 -> 5.11 on the 4600C), so the default 180s wait is too short.
        Give AX models a longer ceiling; other Cambium models keep the default.
        """
        model = self._device_info.model if self._device_info else None
        return 360 if self._is_ax_model(model) else super().firmware_reboot_timeout

    @classmethod
    def _is_ax_model(cls, model: Optional[str]) -> bool:
        """Whether ``model`` is an ePMP-AX (WiFi 6) device.

        Derives the AX model set from ``MODEL_FIRMWARE_PATTERNS`` (the existing
        firmware-compatibility registry) rather than a second hardcoded list,
        and tolerates marketing variants that carry an AX model number as a
        separate token — e.g. ``"ePMP Force 4525"`` normalizes to a key the
        exact-match lookup misses, but shares the ``4525`` token with the AX
        key ``epmp 4525``.
        """
        if not model:
            return False
        model_key = model.lower().replace("cambium ", "").strip()
        patterns = cls.MODEL_FIRMWARE_PATTERNS.get(model_key)
        if patterns and "epmp-ax" in patterns:
            return True
        if model_key.startswith("epmp ax"):
            return True
        ax_numbers = {
            key.split()[-1]
            for key, pats in cls.MODEL_FIRMWARE_PATTERNS.items()
            if "epmp-ax" in pats
        }
        tokens = set(model_key.replace("-", " ").split())
        return bool(tokens & ax_numbers)

    def validate_firmware_for_model(self, firmware_path: str, model: str) -> tuple[bool, str]:
        """Validate that firmware file is compatible with the Cambium model."""
        import os
        filename = os.path.basename(firmware_path).lower()
        model_key = model.lower().replace("cambium ", "").strip()

        # Look up expected patterns for this model
        patterns = self.MODEL_FIRMWARE_PATTERNS.get(model_key)
        # Fallback: "ePMP AX (SKU 53xxx)" -> use AX firmware patterns
        if not patterns and model_key.startswith("epmp ax"):
            patterns = ["epmp-ax", "epmp_ax"]
        if not patterns:
            logger.debug(f"No firmware pattern defined for model {model}, allowing any firmware")
            return True, ""

        for pattern in patterns:
            if pattern in filename:
                logger.debug(f"Firmware {filename} matches pattern {pattern} for model {model}")
                return True, ""

        expected = " or ".join(patterns)
        return False, f"Firmware mismatch: model {model} requires firmware with '{expected}' in filename, but got '{filename}'"

    async def connect(self) -> bool:
        """Connect to Cambium device via REST API or CGI.

        Retries on connection failures (web server not ready) but stops immediately
        on credential rejection or account lockout. Tries HTTPS first, then falls
        back to HTTP if HTTPS never responds (some models like ePMP 4525 default to HTTP).

        Sets self.login_error with details if login fails.
        """
        logger.info(f"[CREDS] ========== CAMBIUM CONNECT START for {self.ip} ==========")

        # Retry connection when device web server isn't ready yet (curl returncode 7).
        # Some Cambium models (e.g., ePMP 4525) default to HTTP instead of HTTPS.
        connect_retry_delay = 10  # Seconds between retries

        # Try HTTPS first (2 attempts), then HTTP as fallback (3 attempts)
        schemes = [
            (f"https://{self.ip}", "HTTPS", 2),
            (f"http://{self.ip}", "HTTP", 3),
        ]

        for scheme_url, scheme_label, max_retries in schemes:
            self._base_url = scheme_url

            for connect_attempt in range(1, max_retries + 1):
                result = await self._connect_once()
                if result:
                    logger.info(f"[CREDS] Connected via {scheme_label}")
                    return True

                # Don't retry if credentials were rejected, account locked, or device is rebooting
                if self.login_error and any(kw in self.login_error.lower() for kw in
                        ["credentials", "password", "locked", "sessions", "rebooting"]):
                    logger.info(f"[CREDS] Not retrying - auth/lockout error: {self.login_error}")
                    return False

                # Clean up failed session before retrying
                if self._session:
                    try:
                        await self._session.close()
                    except Exception:
                        pass
                    self._session = None

                if connect_attempt < max_retries:
                    logger.info(f"[CREDS] {scheme_label} not responding, retry {connect_attempt}/{max_retries - 1} "
                               f"in {connect_retry_delay}s (web server may still be starting)...")
                    await asyncio.sleep(connect_retry_delay)

            # HTTPS exhausted, try HTTP
            if scheme_label == "HTTPS":
                logger.info(f"[CREDS] HTTPS failed after {max_retries} attempts, trying HTTP...")

        logger.info(f"[CREDS] ========== CAMBIUM CONNECT END (failed after HTTPS+HTTP attempts) ==========")
        return False

    async def _connect_once(self) -> bool:
        """Single connection attempt to Cambium device via REST API or CGI.

        Tries credential sets in order to avoid account lockout:
        1. Default credentials (admin/admin) - if password change required, auto-changes it
        2. Custom credentials from credentials.json (if configured)
        3. Backup password from config (if configured)

        Sets self.login_error with details if login fails.
        """
        self.login_error = None  # Clear previous error
        self._password_change_required = False

        try:
            connector = aiohttp.TCPConnector(ssl=False)
            timeout = aiohttp.ClientTimeout(total=30)
            self._session = aiohttp.ClientSession(connector=connector, timeout=timeout)

            # Check if account is locked from previous attempt
            if self._account_locked_until:
                wait_time = self._account_locked_until - asyncio.get_event_loop().time()
                if wait_time > 0:
                    self.login_error = f"Account locked, {int(wait_time)}s until unlock"
                    logger.warning(f"[CREDS] Account locked on {self.ip}, {wait_time:.0f}s until unlock")
                    return False

            # Get custom credential for password change target
            custom_cred = self._get_custom_credential()
            target_password = custom_cred["password"] if custom_cred else None
            logger.info(f"[CREDS] Custom credential loaded: {custom_cred is not None}")

            # Build credential list
            creds_to_try = []

            # Check for backup password in credentials
            backup_password = self.credentials.get("backup_password")

            # If we've already connected successfully, try those credentials first (reconnect after reboot)
            if self._credentials_confirmed:
                logger.info(f"[CREDS] Reconnect mode - using previously confirmed credentials first")
                creds_to_try.append(self.credentials.copy())
                # Also try custom credential (config may have changed the password)
                if custom_cred and custom_cred.get("password") != self.credentials.get("password"):
                    creds_to_try.append(custom_cred)
                # Also try default if different from above
                if self.DEFAULT_CREDENTIALS.get("password") != self.credentials.get("password"):
                    creds_to_try.append(self.DEFAULT_CREDENTIALS.copy())
            else:
                # Fresh device — build credential list
                # self.credentials may be UI-provided overrides (via handler_manager),
                # so check if they differ from defaults before deciding order.
                handler_password = self.credentials.get("password", "")
                default_password = self.DEFAULT_CREDENTIALS.get("password", "")
                handler_is_ui_override = handler_password and handler_password != default_password

                if handler_is_ui_override:
                    # UI override credentials — try those first
                    creds_to_try.append(self.credentials.copy())
                    logger.info(f"[CREDS] Added UI/handler credentials first")

                # Always try default credentials (admin/admin)
                if not handler_is_ui_override:
                    creds_to_try.append(self.DEFAULT_CREDENTIALS.copy())
                    logger.info(f"[CREDS] Added default credentials (admin/admin)")

                # Add custom credential from credentials.json if different from what we already have
                if custom_cred:
                    custom_password = custom_cred.get("password", "")
                    already_have = any(c.get("password") == custom_password for c in creds_to_try)
                    if not already_have:
                        creds_to_try.append(custom_cred)
                        logger.info(f"[CREDS] Added custom credential from credentials.json")

                # Add default if UI override was first and default not yet added
                if handler_is_ui_override:
                    already_have_default = any(c.get("password") == default_password for c in creds_to_try)
                    if not already_have_default:
                        creds_to_try.append(self.DEFAULT_CREDENTIALS.copy())
                        logger.info(f"[CREDS] Added default credentials (admin/admin)")

                # Add backup password as last option if configured and different
                if backup_password:
                    backup_cred = {"username": self.credentials.get("username", "admin"), "password": backup_password}
                    already_have = any(c.get("password") == backup_password for c in creds_to_try)
                    if not already_have:
                        creds_to_try.append(backup_cred)
                        logger.info(f"[CREDS] Added backup credential")

            logger.info(f"[CREDS] Will try {len(creds_to_try)} credential set(s)")

            # Save original credentials so we can restore on failure
            saved_credentials = self.credentials.copy()

            # Track if we got any response from device (vs connection failure)
            device_responded = False
            any_creds_rejected = False

            # Try each credential set
            for i, creds in enumerate(creds_to_try):
                username = creds["username"]
                password = creds["password"]
                logger.info(f"[CREDS] Attempt {i+1}/{len(creds_to_try)}: Trying {username}/{'*' * len(password) if password else '(empty)'} for {self.ip}")

                # Temporarily set credentials for this login attempt
                self.credentials["username"] = username
                self.credentials["password"] = password

                # Try CGI login (most reliable for ePMP)
                success, creds_rejected = await self._try_cgi_login()
                if creds_rejected:
                    device_responded = True
                    any_creds_rejected = True
                if success:
                    self._use_cgi = True
                    self._credentials_confirmed = True
                    logger.info(f"[CREDS] SUCCESS! Logged in with {username} (CGI mode)")

                    # Check if password change is required and we have a target password
                    if self._password_change_required and target_password:
                        logger.info(f"[CREDS] Device requires password change, changing from default to configured password")
                        if await self._change_default_password(target_password):
                            logger.info(f"[CREDS] Password changed successfully on {self.ip}")
                            # Update credentials to new password
                            self.credentials["password"] = target_password
                        else:
                            logger.warning(f"[CREDS] Failed to change password on {self.ip}, continuing anyway")

                    logger.info(f"[CREDS] ========== CAMBIUM CONNECT END (success) ==========")
                    return True

                # Check for lockout - stop immediately
                if self._account_locked_until:
                    self.login_error = "Account locked due to failed login attempts"
                    logger.error(f"Account locked on {self.ip}")
                    return False

                # If credentials were rejected, try next set
                if creds_rejected:
                    logger.info(f"[CREDS] Credentials REJECTED for {self.ip}, trying next...")
                    continue

                # Try API login as fallback
                success, creds_rejected = await self._try_api_login()
                if creds_rejected:
                    device_responded = True
                    any_creds_rejected = True
                if success:
                    self._use_cgi = False
                    self._credentials_confirmed = True
                    logger.info(f"[CREDS] SUCCESS! Logged in with {username} (API mode)")

                    # Check if password change is required
                    if self._password_change_required and target_password:
                        logger.info(f"[CREDS] Device requires password change, changing from default to configured password")
                        if await self._change_default_password(target_password):
                            logger.info(f"[CREDS] Password changed successfully on {self.ip}")
                            self.credentials["password"] = target_password
                        else:
                            logger.warning(f"[CREDS] Failed to change password on {self.ip}, continuing anyway")

                    logger.info(f"[CREDS] ========== CAMBIUM CONNECT END (success) ==========")
                    return True

                if self._account_locked_until:
                    self.login_error = "Account locked due to failed login attempts"
                    logger.error(f"Account locked on {self.ip}")
                    return False

            # All attempts failed — restore original credentials to prevent corruption
            self.credentials.update(saved_credentials)

            # Determine failure reason (don't overwrite specific error already set by handler)
            if not self.login_error:
                if any_creds_rejected:
                    self.login_error = "Invalid credentials - please enter correct password"
                    logger.error(f"[CREDS] FAILED for {self.ip} - all {len(creds_to_try)} credential sets rejected")
                else:
                    self.login_error = "Device not responding - check network connectivity"
                    logger.error(f"[CREDS] FAILED for {self.ip} - device did not respond (connection issue)")
            else:
                logger.error(f"[CREDS] FAILED for {self.ip} - {self.login_error}")
            logger.info(f"[CREDS] ========== CAMBIUM CONNECT END (failed) ==========")
            return False

        except Exception as e:
            self.login_error = f"Connection error: {str(e)}"
            logger.error(f"Failed to connect to Cambium at {self.ip}: {e}")
            return False

    async def _change_default_password(self, new_password: str, wpa_key: str = None) -> bool:
        """Change the default password on first login using set_param endpoint.

        Called automatically when device requires password change (first-boot setup).
        This uses the /admin/set_param endpoint which sets both admin password and WPA key.

        Args:
            new_password: The new admin password to set
            wpa_key: The WPA key to set (required for first-boot). If not provided,
                     will try to get from credentials or use a default.
        """
        try:
            if not self._stok:
                logger.error("No STOK token available for password change")
                return False

            # Get WPA key - try credentials first, then use a default
            if not wpa_key:
                wpa_key = self.credentials.get("wpa_key", "")
            if not wpa_key:
                # Use the new password as WPA key if not specified (will be overwritten by config)
                wpa_key = new_password
                logger.warning(f"No WPA key provided, using password as temporary WPA key")

            # Use set_param endpoint for first-boot setup (confirmed working)
            set_param_url = f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/set_param"

            # Build the payload matching browser behavior
            changed_elements = json.dumps({
                "device_props": {
                    "admin_password": new_password,
                    "crashReporterEnable": self.SM_FLEET_POLICY["crashReporterEnable"],
                    "wirelessInterfaceEncryptionKey": wpa_key
                },
                "template_props": {
                    "config_id": "0"
                }
            })

            form_data = f"changed_elements={urllib.parse.quote(changed_elements)}&debug=true"

            proc, stdout, _ = await self._run_curl_with_stdin_config(
                [
                    "curl", "-s", "-k", "-m", "15",
                    "--interface", self.interface,
                    "-b", self._cookie_file,
                    "-X", "POST",
                    "-H", "Content-Type: application/x-www-form-urlencoded",
                ],
                set_param_url,
                form_data=form_data,
            )

            if proc.returncode == 0:
                response = stdout.decode("utf-8", errors="ignore")
                logger.debug("set_param returned a response")
                # Check for success
                if self._curl_application_success("First-boot setup", stdout) is True:
                    logger.info(f"First-boot setup completed via set_param on {self.ip}")
                    return True

            # Fallback: try older password change methods
            logger.warning(f"set_param failed, trying fallback methods")
            old_password = self.DEFAULT_CREDENTIALS["password"]

            # Method 2: REST API password change
            change_url = f"{self._base_url}/api/system/password"
            payload = {
                "oldPassword": old_password,
                "newPassword": new_password,
            }
            proc, stdout, _ = await self._run_curl_with_stdin_config(
                [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-X", "POST",
                    "-H", "Content-Type: application/json",
                ],
                change_url,
                form_data=json.dumps(payload),
            )
            if proc.returncode == 0:
                response = stdout.decode("utf-8", errors="ignore")
                if self._curl_application_success("Password change", stdout) is True:
                    return True

            return False

        except Exception as e:
            logger.error(f"Error changing default password: {e}")
            return False

    def required_secrets(self) -> list:
        """Require secured SM access and a deployment login before config apply."""
        return ["wpa_key", "management_password", "installer_password"]

    def pending_secrets(self) -> Dict[str, str]:
        values = super().pending_secrets()
        password = self._deployment_password
        if not password or password == self.DEFAULT_CREDENTIALS["password"]:
            tagged = self._get_custom_credential() or {}
            password = tagged.get("password", "") if tagged.get("username", "admin") == "admin" else ""
        values["management_password"] = password
        return values

    async def _verify_management_password(self, password: str) -> bool:
        probe = CambiumHandler(ip=self.ip, credentials={"username": "admin", "password": password}, interface=self.interface)
        probe._base_url = self._base_url
        try:
            ok, _ = await probe._try_cgi_login_curl("admin", password)
            return bool(ok and await probe._get_config_curl())
        except Exception:
            return False
        finally:
            await probe.disconnect()

    async def _apply_management_password(self, password: str) -> bool:
        """Use set_account_params, confirmed by the 4518 HAR and live readback."""
        if not password or password == self.DEFAULT_CREDENTIALS["password"] or not self._stok:
            return False
        form = "changed_elements=" + urllib.parse.quote(json.dumps({
            "device_props": {"admin_password": password},
        })) + "&debug=true"
        try:
            proc, stdout, _ = await self._run_curl_with_stdin_config(
                ["curl", "-s", "-k", "-m", "30", "--interface", self.interface,
                 "-b", self._cookie_file, "-X", "POST", "-H",
                 "Content-Type: application/x-www-form-urlencoded"],
                self._base_url + "/cgi-bin/luci/;stok=" + self._stok + "/admin/set_account_params",
                form_data=form,
            )
            result = json.loads(stdout)
            if proc.returncode != 0 or result.get("success") not in (1, "1") or result.get("err"):
                return False
            self.credentials.update({"username": "admin", "password": password})
            self._credentials_confirmed = True
            await asyncio.sleep(3)
            return await self._verify_management_password(password)
        except Exception:
            logger.error("Cambium management password apply or verification failed")
            return False

    async def _verify_installer_password(self, password: str) -> bool:
        probe = CambiumHandler(ip=self.ip, credentials={}, interface=self.interface)
        probe._base_url = self._base_url
        try:
            ok, _ = await probe._try_cgi_login_curl("installer", password)
            return bool(ok)
        finally:
            await probe.disconnect()

    async def _ensure_installer_account(self, password: str) -> bool:
        """Enable and secure the built-in installer for every Cambium model.

        The 4625 HAR account write (entry 252) supplies both fields together.
        No template may enable this account without its intended secret.
        """
        if not password or not self._stok:
            return False
        live = await self._get_config_curl()
        if not live:
            return False
        if str(live.get("installer_user_enabled")) == "1" and await self._verify_installer_password(password):
            return True
        form = "changed_elements=" + urllib.parse.quote(json.dumps({
            "device_props": {"installer_user_enabled": "1", "installer_password": password},
        })) + "&debug=true"
        try:
            proc, stdout, _ = await self._run_curl_with_stdin_config(
                ["curl", "-s", "-k", "-m", "30", "--interface", self.interface,
                 "-b", self._cookie_file, "-X", "POST", "-H",
                 "Content-Type: application/x-www-form-urlencoded"],
                self._base_url + "/cgi-bin/luci/;stok=" + self._stok + "/admin/set_account_params",
                form_data=form,
            )
            result = json.loads(stdout)
            if proc.returncode != 0 or result.get("success") not in (1, "1") or result.get("err"):
                return False
            await asyncio.sleep(3)
            live = await self._get_config_curl()
            return str(live.get("installer_user_enabled")) == "1" and await self._verify_installer_password(password)
        except Exception:
            logger.error("Cambium installer account apply or verification failed")
            return False

    async def apply_secrets(self, secrets: Dict[str, str]) -> bool:
        installer_password = secrets.get("installer_password", "")
        if not installer_password:
            logger.error("A Cambium installer deployment credential is required")
            return False
        if not await self._apply_radio_and_admin_secrets(secrets):
            return False
        return await self._ensure_installer_account(installer_password)

    async def _apply_radio_and_admin_secrets(self, secrets: Dict[str, str]) -> bool:
        """Require exact secret readback and fresh standard-admin access."""
        password = secrets.get("management_password", "")
        if not password or password == self.DEFAULT_CREDENTIALS["password"]:
            logger.error("A non-default Cambium admin deployment credential is required")
            return False
        props = {}
        for key, field in (("wpa_key", "wirelessInterfaceEncryptionKey"),
                           ("snmp_community", "snmpReadOnlyCommunity"),
                           ("snmp_write_community", "snmpReadWriteCommunity")):
            if secrets.get(key):
                props[field] = secrets[key]
        live = await self._get_config_curl()
        if not live:
            return False
        password_ok = await self._verify_management_password(password)
        if all(str(live.get(k, "")) == str(v) for k, v in props.items()):
            return password_ok or await self._apply_management_password(password)
        # The 4518 rejects changes while its factory RW community remains
        # shorter than eight characters. Never replace it with the RO secret.
        if len(str(live.get("snmpReadWriteCommunity", ""))) < 8 and not secrets.get("snmp_write_community"):
            logger.error("A Cambium SNMP read-write deployment community is required")
            return False
        previous = self._last_applied_config
        try:
            applied = await self._send_set_param(props)
        finally:
            self._last_applied_config = previous
        if not applied:
            return False
        # Config commits and authentication reload are asynchronous.
        for attempt in range(5):
            await asyncio.sleep(3)
            readback = await self._get_config_curl()
            if not readback:
                ok, rejected = await self._try_cgi_login_curl(self.credentials.get("username", "admin"), self.credentials.get("password", ""))
                if rejected or self._account_locked_until:
                    return False
                if ok:
                    readback = await self._get_config_curl()
            expected = {k: v for k, v in props.items() if k != "admin_password"}
            if readback and all(str(readback.get(k, "")) == str(v) for k, v in expected.items()):
                if not password_ok:
                    return await self._apply_management_password(password)
                return await self._verify_management_password(password)
        return False

    def _get_custom_credential(self) -> Optional[Dict[str, str]]:
        """Get ONE custom credential for Cambium devices.

        Returns the first custom credential found, or None if not configured.
        Only returns one to avoid account lockout (max 2 total attempts).
        Always reads fresh from file to pick up UI changes without restart.
        """
        try:
            # Always read fresh from credentials file (not cached)
            settings_paths = [
                # Primary: repo data path (where web API saves)
                Path("/var/lib/provisioner/repo/credentials.json"),
                # Fallback paths
                Path("/var/lib/provisioner/credentials.json"),
                Path("/opt/provisioner/credentials.json"),
                Path.home() / ".provisioner" / "credentials.json",
            ]

            for path in settings_paths:
                if path.exists():
                    with open(path) as f:
                        data = json.load(f)
                        cambium_creds = data.get("cambium")

                        # Handle different formats - only return first credential
                        if isinstance(cambium_creds, dict):
                            logger.info(f"Loaded custom Cambium credential from {path}")
                            return cambium_creds
                        elif isinstance(cambium_creds, list) and len(cambium_creds) > 0:
                            logger.info(f"Loaded Cambium credential from {path}: {cambium_creds[0].get('username', 'unknown')}")
                            return cambium_creds[0]  # Only first one

            return None
        except Exception as e:
            logger.warning(f"Could not load custom credential: {e}")
            return None

    async def _try_api_login(self) -> Tuple[bool, bool]:
        """Try modern JSON API login.

        Returns:
            Tuple of (success, credentials_rejected) - if credentials_rejected is True,
            caller should not retry with same credentials via other methods.
        """
        try:
            login_url = f"{self._base_url}{self.API_ENDPOINTS['login']}"
            payload = {
                "username": self.credentials.get("username", "admin"),
                "password": self.credentials.get("password", "admin"),
            }

            async with self._session.post(login_url, json=payload) as response:
                text = await response.text()

                # Check for credential rejection in response
                rejection_patterns = [
                    "user_or_pass_is_not_correct",
                    "invalid_user_or_password",
                    "incorrect password",
                    "invalid credentials",
                    "authentication failed",
                    "unauthorized",
                ]
                for pattern in rejection_patterns:
                    if pattern.lower() in text.lower():
                        logger.warning(f"API credentials rejected by {self.ip}: {pattern}")
                        return False, True

                # Check for account lockout
                lockout_match = re.search(r'account is locked.*?(\d+)\s*minutes?\s*left', text, re.IGNORECASE)
                if lockout_match:
                    lockout_minutes = int(lockout_match.group(1))
                    logger.warning(f"Account locked on {self.ip}, {lockout_minutes} minutes until unlock")
                    self._account_locked_until = asyncio.get_event_loop().time() + (lockout_minutes * 60)
                    return False, True

                if response.status == 200:
                    try:
                        data = json.loads(text)
                        self._auth_token = data.get("token") or data.get("sessionId") or data.get("session_id")
                        if self._auth_token:
                            self._connected = True
                            logger.info(f"Connected to Cambium at {self.ip} (API mode)")
                            return True, False
                    except json.JSONDecodeError:
                        pass

                # Try alternate endpoint
                login_url = f"{self._base_url}/api/login"
                async with self._session.post(login_url, json=payload) as response:
                    text = await response.text()

                    # Check rejection on alternate endpoint too
                    for pattern in rejection_patterns:
                        if pattern.lower() in text.lower():
                            logger.warning(f"API credentials rejected by {self.ip}: {pattern}")
                            return False, True

                    if response.status == 200:
                        try:
                            data = json.loads(text)
                            self._auth_token = data.get("token") or data.get("sessionId")
                            if self._auth_token:
                                self._connected = True
                                logger.info(f"Connected to Cambium at {self.ip} (API mode)")
                                return True, False
                        except json.JSONDecodeError:
                            pass

        except Exception as e:
            logger.debug(f"API login failed: {e}")

        return False, False

    async def _try_cgi_login(self) -> Tuple[bool, bool]:
        """Try CGI/form-based login for ePMP devices.

        Returns:
            Tuple of (success, credentials_rejected) - if credentials_rejected is True,
            caller should not retry with same credentials via other methods.
        """
        username = self.credentials.get("username", "admin")
        password = self.credentials.get("password", "admin")

        # Use curl when interface binding is needed
        if self.interface:
            return await self._try_cgi_login_curl(username, password)

        # Use aiohttp when no interface binding needed
        try:
            login_url = f"{self._base_url}/cgi-bin/luci"
            payload = {
                "username": username,
                "password": password,
            }

            async with self._session.post(
                login_url,
                data=payload,
                allow_redirects=False
            ) as response:
                if response.status == 200:
                    try:
                        data = await response.json()
                        if "stok" in data:
                            self._stok = data["stok"]
                            self._connected = True
                            logger.info(f"Connected to Cambium at {self.ip} (CGI mode, stok={self._stok[:8]}...)")
                            return True, False
                    except Exception:
                        pass

                    cookies = response.cookies
                    if cookies:
                        self._session_cookie = str(cookies)
                        self._connected = True
                        logger.info(f"Connected to Cambium at {self.ip} (CGI mode)")
                        return True, False

        except Exception as e:
            logger.debug(f"CGI login failed: {e}")

        return False, False

    async def _try_cgi_login_curl(self, username: str, password: str) -> Tuple[bool, bool]:
        """Try CGI login using curl with interface binding.

        Returns:
            Tuple of (success, credentials_rejected) - if credentials_rejected is True,
            caller should not retry with same credentials via other methods.
        """
        import tempfile

        try:
            login_url = f"{self._base_url}/cgi-bin/luci"
            logger.info(f"Attempting CGI login to {login_url} via interface {self.interface}")

            # Create cookie file if not already exists
            if not self._cookie_file:
                cookie_fd = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
                self._cookie_file = cookie_fd.name
                cookie_fd.close()

            # Keep the login form and URL out of the curl process argv. The
            # process list is visible to other local users on the provisioner.
            login_form = (
                f"username={urllib.parse.quote(username, safe='')}"
                f"&password={urllib.parse.quote(password, safe='')}"
            )
            proc, stdout, stderr = await self._run_curl_with_stdin_config(
                [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-c", self._cookie_file, "-b", self._cookie_file,
                    "-X", "POST",
                    "-H", "Content-Type: application/x-www-form-urlencoded",
                ],
                login_url,
                form_data=login_form,
            )

            logger.info(f"CGI login curl returncode: {proc.returncode}, stdout len: {len(stdout) if stdout else 0}")
            if stderr:
                logger.debug(f"CGI login curl stderr length: {len(stderr)}")

            if proc.returncode == 0 and stdout:
                response = stdout.decode("utf-8", errors="ignore")
                logger.debug(f"CGI login response length: {len(response)}")

                # Check for explicit credential rejection
                rejection_patterns = [
                    "user_or_pass_is_not_correct",
                    "invalid_user_or_password",
                    "incorrect password",
                    "invalid credentials",
                    "authentication failed",
                    "auth_failed",  # Cambium returns {"msg":"auth_failed","success":0}
                ]
                for pattern in rejection_patterns:
                    if pattern.lower() in response.lower():
                        logger.warning(f"Credentials rejected by {self.ip}: {pattern}")
                        return False, True

                # Check for software upgrade in progress - device is still applying firmware.
                # Don't spin here — wait_for_reboot() handles the full boot-up check.
                # Just signal that the device isn't ready yet (not a credential rejection).
                if "sw_upgrade_is_in_progress" in response.lower():
                    logger.info(f"Device {self.ip} firmware upgrade still in progress, not ready for login")
                    return False, False

                # Check for factory reset state — device needs reboot after firmware flash.
                # Cambium returns {"msg":"reset_has_been_done","success":0} when firmware
                # was written to flash but device hasn't rebooted yet. Send a reboot now.
                if "reset_has_been_done" in response.lower():
                    logger.warning(f"Device {self.ip} reports reset_has_been_done — sending reboot to complete firmware update")
                    await self._send_bare_reboot()
                    self.login_error = "Device rebooting to complete firmware update (reset_has_been_done)"
                    return False, False

                # Check for max users reached (too many active sessions)
                # Treat as lockout (not credential rejection) to prevent connect() from
                # rotating to the next credential set and corrupting self.credentials
                if "max_user_number_reached" in response.lower():
                    logger.warning(f"Device {self.ip} has too many active sessions - treating as lockout")
                    self.login_error = "Too many active sessions on device - wait for timeout or reboot device"
                    self._account_locked_until = asyncio.get_event_loop().time() + 60
                    return False, False

                # Check for account lockout
                lockout_match = re.search(r'account is locked.*?(\d+)\s*minutes?\s*left', response, re.IGNORECASE)
                if lockout_match:
                    lockout_minutes = int(lockout_match.group(1))
                    logger.warning(f"Account locked on {self.ip}, {lockout_minutes} minutes until unlock")
                    # Store lockout info for later handling
                    self._account_locked_until = asyncio.get_event_loop().time() + (lockout_minutes * 60)
                    return False, True

                # Check for forced password change requirement (common on first login with default creds)
                # Don't return immediately - check if we still got a session we can use
                password_change_patterns = [
                    "password_change_required",
                    "must change password",
                    "change your password",
                    "password must be changed",
                    "password_expired",
                    "changePassword",
                    "newPasswordRequired",
                ]
                password_change_detected = False
                for pattern in password_change_patterns:
                    if pattern.lower() in response.lower():
                        logger.warning(f"Device {self.ip} requires password change on first login")
                        self._password_change_required = True
                        password_change_detected = True
                        break

                # Try to parse as JSON (modern firmware returns JSON with stok)
                try:
                    # Response might have cookie jar at the start, try to find JSON
                    for line in response.split("\n"):
                        line = line.strip()
                        if line.startswith("{"):
                            data = json.loads(line)
                            if "stok" in data:
                                self._stok = data["stok"]
                                self._connected = True
                                logger.info("Connected to Cambium via CGI (session token present)")
                                return True, False
                except json.JSONDecodeError:
                    pass

                # Check if login succeeded by presence of userRole or clientIpAddr
                if "userRole" in response or "clientIpAddr" in response:
                    self._connected = True
                    logger.info(f"Connected to Cambium at {self.ip} via {self.interface} (CGI mode)")
                    return True, False

                # If password change was detected but we couldn't get a session,
                # the device may not allow any operations until password is changed manually
                if password_change_detected:
                    self.login_error = "Device requires password change - may need manual login first"
                    return False, True

            logger.debug(f"CGI login curl failed: returncode={proc.returncode}, stderr={stderr.decode()}")

        except Exception as e:
            logger.debug(f"CGI login curl exception: {e}")

        return False, False

    async def disconnect(self) -> None:
        """Disconnect from the device and release session."""
        try:
            # Logout CGI mode session (using stok + session cookie).
            #
            # LuCI requires BOTH the stok URL token AND the sysauth_* session
            # cookie to authenticate the logout. Without the cookie the device
            # treats the call as anonymous and ignores it — the session leaks
            # until idle-timeout (~15 min). When several Cambium provisioning
            # cycles run back-to-back the device hits its session limit and
            # later logins fail with `max_user_number_reached`, which the
            # handler reports as a lockout.
            if self._stok and self.interface:
                logout_url = f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/logout"
                cmd = [
                    "curl", "-s", "-k", "-m", "5",
                    "--interface", self.interface,
                    "-X", "POST",
                    "-d", "",  # Empty body required to avoid 411 Length Required
                    "-o", "/dev/null",
                    "-w", "%{http_code}",
                ]
                if self._cookie_file:
                    cmd.extend(["-b", self._cookie_file])
                proc, stdout, _ = await self._run_curl_with_stdin_config(cmd, logout_url)
                status = stdout.decode("ascii", errors="ignore").strip()
                if status == "200":
                    logger.info(f"CGI logout OK for {self.ip}")
                else:
                    logger.warning(
                        f"CGI logout for {self.ip} returned HTTP {status or '?'} "
                        f"(session may still be held on device)"
                    )

            # Logout API mode session
            if self._session and self._auth_token:
                try:
                    logout_url = f"{self._base_url}{self.API_ENDPOINTS['logout']}"
                    await self._session.post(logout_url, headers=self._get_auth_headers())
                except Exception:
                    pass

            if self._session:
                await self._session.close()
                self._session = None

            # Clean up cookie file
            if self._cookie_file:
                try:
                    import os
                    os.unlink(self._cookie_file)
                except Exception:
                    pass
                self._cookie_file = None

        except Exception as e:
            logger.debug(f"Error during disconnect: {e}")

        self._auth_token = None
        self._session_cookie = None
        self._stok = None
        self._connected = False
        logger.info(f"Disconnected from Cambium at {self.ip}")

    def _get_auth_headers(self) -> Dict[str, str]:
        """Get headers with authentication."""
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"
            headers["X-Auth-Token"] = self._auth_token
        return headers

    async def _api_get(self, endpoint: str) -> Dict[str, Any]:
        """Make authenticated GET request."""
        if not self._session:
            raise RuntimeError("Not connected")

        url = f"{self._base_url}{endpoint}"
        async with self._session.get(url, headers=self._get_auth_headers()) as response:
            response.raise_for_status()
            return await response.json()

    async def _api_post(self, endpoint: str, data: Dict[str, Any] = None) -> Dict[str, Any]:
        """Make authenticated POST request."""
        if not self._session:
            raise RuntimeError("Not connected")

        url = f"{self._base_url}{endpoint}"
        async with self._session.post(
            url,
            headers=self._get_auth_headers(),
            json=data
        ) as response:
            response.raise_for_status()
            try:
                return await response.json()
            except:
                return {"status": "ok", "text": await response.text()}

    async def _cgi_get(self, endpoint: str) -> str:
        """Make CGI GET request."""
        if not self._session:
            raise RuntimeError("Not connected")

        url = f"{self._base_url}{endpoint}"
        async with self._session.get(url) as response:
            return await response.text()

    async def _cgi_post(self, endpoint: str, data: Dict[str, Any] = None) -> str:
        """Make CGI POST request."""
        if not self._session:
            raise RuntimeError("Not connected")

        url = f"{self._base_url}{endpoint}"
        async with self._session.post(url, data=data) as response:
            return await response.text()

    async def get_info(self) -> DeviceInfo:
        """Get device information from Cambium device."""
        info = DeviceInfo(device_type=self.device_type, ip_address=self.ip)

        try:
            # Use curl when interface binding is needed (VLAN mode)
            if self.interface and self._stok:
                return await self._get_info_curl()

            if not self._use_cgi:
                # Modern API
                system_data = await self._api_get(self.API_ENDPOINTS["system"])
                info.model = (
                    system_data.get("model") or
                    system_data.get("productName") or
                    system_data.get("product_name")
                )
                info.serial_number = (
                    system_data.get("serialNumber") or
                    system_data.get("serial_number") or
                    system_data.get("sn")
                )
                info.mac_address = system_data.get("macAddress", system_data.get("mac", "")).upper()
                info.hostname = (
                    system_data.get("deviceName") or
                    system_data.get("device_name") or
                    system_data.get("hostname")
                )
                info.firmware_version = (
                    system_data.get("softwareVersion") or
                    system_data.get("software_version") or
                    system_data.get("firmwareVersion") or
                    system_data.get("firmware_version")
                )
                info.hardware_version = system_data.get("hardwareVersion", system_data.get("hardware_version"))

                # Get status
                try:
                    status_data = await self._api_get(self.API_ENDPOINTS["status"])
                    info.uptime = status_data.get("uptime")
                    info.extra["link_status"] = status_data.get("linkStatus", status_data.get("link_status"))
                    info.extra["signal_strength"] = status_data.get("signalStrength", status_data.get("rssi"))
                    info.extra["connected_aps"] = status_data.get("connectedAPs")
                    info.extra["mode"] = status_data.get("deviceMode", status_data.get("mode"))
                except Exception:
                    pass

            else:
                # CGI mode - parse HTML/text response
                status_text = await self._cgi_get("/cgi-bin/status.cgi")
                info = self._parse_cgi_status(status_text, info)

        except Exception as e:
            logger.error(f"Failed to get device info: {e}")

        self._device_info = info
        return info

    async def _get_info_curl(self) -> DeviceInfo:
        """Get device info using curl with interface binding.

        For ePMP devices in VLAN mode. Note: Modern ePMP firmware uses WebSockets
        for data transfer, not REST API. Device info retrieval is limited to:
        - MAC address: from ARP table (after communicating with device)
        - Model: from SKU code in /js/cambium_sku.js
        - Firmware: from /js/cambium_sku.js
        - Serial: NOT available via HTTP (WebSocket only)
        """
        info = DeviceInfo(device_type=self.device_type, ip_address=self.ip)

        # 1. Get MAC address from ARP table (populated after login/curl communication)
        try:
            proc = await asyncio.create_subprocess_exec(
                "ip", "neigh", "show", "dev", self.interface,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            if proc.returncode == 0 and stdout:
                arp_output = stdout.decode("utf-8", errors="ignore")
                # Look for: 169.254.1.1 lladdr bc:e6:7c:77:ff:13 REACHABLE
                for line in arp_output.split("\n"):
                    if self.ip in line and "lladdr" in line:
                        parts = line.split()
                        lladdr_idx = parts.index("lladdr") if "lladdr" in parts else -1
                        if lladdr_idx >= 0 and lladdr_idx + 1 < len(parts):
                            info.mac_address = parts[lladdr_idx + 1].upper().replace("-", ":")
                            logger.info(f"Got MAC from ARP: {info.mac_address}")
                            break
        except Exception as e:
            logger.debug(f"ARP lookup failed: {e}")

        # 2. Get SKU and firmware from cambium_sku.js (doesn't require auth)
        # Format: window.sku = 53544; window.systemConfigLanguage = 'en';
        #         window.cambiumFWVersion = 'Version 5.10.4';
        try:
            proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-m", "10",
                "--interface", self.interface,
                f"{self._base_url}/js/cambium_sku.js",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            if proc.returncode == 0 and stdout:
                sku_content = stdout.decode("utf-8", errors="ignore")
                logger.debug(f"SKU file content: {sku_content}")

                # Extract firmware version: window.cambiumFWVersion = 'Version 5.10.4';
                fw_match = re.search(r'cambiumFWVersion\s*=\s*["\'](?:Version\s*)?([^"\']+)', sku_content)
                if fw_match:
                    info.firmware_version = fw_match.group(1).strip()
                    logger.info(f"Got firmware version from SKU: {info.firmware_version}")

                # Extract SKU code: window.sku = 53544;
                sku_match = re.search(r'window\.sku\s*=\s*(\d+)', sku_content)
                if sku_match:
                    sku_code = sku_match.group(1)
                    info.extra["sku"] = sku_code
                    # Known SKU mappings (add more as discovered)
                    # These map Cambium internal SKU codes to human-readable model names
                    sku_to_model = {
                        "35": "Force 300-25",
                        "55": "Force 300-25",
                        "38": "Force 300-16",
                        "49": "Force 300-19",
                        "62": "ePMP 3000 MP",
                        "53544": "ePMP 4518",
                        "53545": "ePMP 4525",
                        "53264": "ePMP 4600",
                        "53520": "ePMP 4600C",
                        "53560": "ePMP 4616",
                        "53561": "ePMP 4625",
                    }
                    if sku_code in sku_to_model:
                        info.model = sku_to_model[sku_code]
                    elif sku_code.startswith("53"):
                        # 53xxx SKUs are ePMP AX series (WiFi 6)
                        info.model = f"ePMP AX (SKU {sku_code})"
                        logger.info(f"SKU {sku_code} -> ePMP AX series (53xxx)")
                    else:
                        info.model = f"Cambium ePMP (SKU {sku_code})"
                    logger.info(f"Got SKU code {sku_code}: {info.model}")

        except Exception as e:
            logger.debug(f"SKU file fetch failed: {e}")

        # 3. Try SNMP if available (common OIDs) - usually disabled on Cambium
        try:
            # sysDescr.0
            proc = await asyncio.create_subprocess_exec(
                "snmpget", "-v2c", "-c", "public", "-t", "2", "-r", "1",
                self.ip, "1.3.6.1.2.1.1.1.0",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            if proc.returncode == 0 and stdout:
                snmp_output = stdout.decode("utf-8", errors="ignore")
                # Parse sysDescr for model/version info
                if "STRING:" in snmp_output:
                    sys_descr = snmp_output.split("STRING:")[1].strip().strip('"')
                    info.extra["snmp_sysdescr"] = sys_descr
                    # Try to extract model from sysDescr
                    model_match = re.search(r'(ePMP\s*\d+|PMP\s*\d+|Force\s*\d+)', sys_descr, re.IGNORECASE)
                    if model_match:
                        info.model = model_match.group(1)
                    # Try to extract version
                    version_match = re.search(r'(\d+\.\d+(?:\.\d+)?)', sys_descr)
                    if version_match:
                        info.firmware_version = version_match.group(1)
                    logger.info(f"Got device info from SNMP: model={info.model}, fw={info.firmware_version}")
        except FileNotFoundError:
            logger.debug("snmpget not available")
        except Exception as e:
            logger.debug(f"SNMP query failed: {e}")

        # 4. Fallback to generic model if we couldn't determine specific
        if not info.model:
            info.model = "Cambium ePMP"

        logger.info(f"Device info for {self.ip}: model={info.model}, fw={info.firmware_version}")
        self._device_info = info
        return info

    def _parse_json_info(self, data: dict, info: DeviceInfo) -> DeviceInfo:
        """Parse device info from JSON response (various formats)."""
        # Handle nested structures
        if "result" in data:
            data = data["result"]
        if "data" in data:
            data = data["data"]
        if "system" in data:
            system = data["system"]
            data.update(system)

        # Extract model
        info.model = (
            data.get("model") or
            data.get("productName") or
            data.get("product_name") or
            data.get("deviceModel") or
            data.get("device_model") or
            data.get("product")
        )

        # Extract serial number
        info.serial_number = (
            data.get("serialNumber") or
            data.get("serial_number") or
            data.get("serial") or
            data.get("sn") or
            data.get("msn")
        )

        # Extract MAC address
        mac = (
            data.get("macAddress") or
            data.get("mac_address") or
            data.get("mac") or
            data.get("ethMac") or
            data.get("wlanMac")
        )
        if mac:
            info.mac_address = mac.upper().replace("-", ":")

        # Extract hostname
        info.hostname = (
            data.get("deviceName") or
            data.get("device_name") or
            data.get("hostname") or
            data.get("name") or
            data.get("systemName")
        )

        # Extract firmware version
        info.firmware_version = (
            data.get("softwareVersion") or
            data.get("software_version") or
            data.get("firmwareVersion") or
            data.get("firmware_version") or
            data.get("firmware") or
            data.get("version") or
            data.get("swVersion")
        )

        # Extract hardware version
        info.hardware_version = (
            data.get("hardwareVersion") or
            data.get("hardware_version") or
            data.get("hwVersion")
        )

        # Extract uptime
        info.uptime = data.get("uptime") or data.get("systemUptime")

        # Extra info
        for key in ["linkStatus", "link_status", "signalStrength", "rssi", "snr", "mode", "deviceMode"]:
            if key in data:
                info.extra[key] = data[key]

        return info

    def _parse_cgi_status(self, html: str, info: DeviceInfo) -> DeviceInfo:
        """Parse device info from CGI HTML response."""
        # Common patterns in ePMP status pages
        patterns = {
            "model": r"(?:Product|Model|Device).*?:\s*([^\n<]+)",
            "serial": r"(?:Serial|SN).*?:\s*([A-Z0-9]+)",
            "mac": r"(?:MAC|Ethernet).*?:\s*([0-9A-Fa-f:]{17})",
            "firmware": r"(?:Firmware|Software|Version).*?:\s*([\d.]+)",
            "hostname": r"(?:Device Name|Hostname).*?:\s*([^\n<]+)",
        }

        for field, pattern in patterns.items():
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                value = match.group(1).strip()
                if field == "model":
                    info.model = value
                elif field == "serial":
                    info.serial_number = value
                elif field == "mac":
                    info.mac_address = value.upper()
                elif field == "firmware":
                    info.firmware_version = value
                elif field == "hostname":
                    info.hostname = value

        return info

    async def backup_config(self) -> bytes:
        """Backup device configuration."""
        if not self._session:
            raise RuntimeError("Not connected")

        try:
            if not self._use_cgi:
                url = f"{self._base_url}{self.API_ENDPOINTS['backup']}"
                async with self._session.get(url, headers=self._get_auth_headers()) as response:
                    response.raise_for_status()
                    return await response.read()
            else:
                url = f"{self._base_url}{self.CGI_ENDPOINTS['backup']}"
                async with self._session.get(url) as response:
                    return await response.read()

        except Exception as e:
            logger.error(f"Failed to backup config: {e}")
            raise

    async def get_config(self) -> Dict[str, Any]:
        """Get current device configuration."""
        if not self._use_cgi:
            return await self._api_get(self.API_ENDPOINTS["config_get"])
        else:
            text = await self._cgi_get(self.CGI_ENDPOINTS["config"])
            try:
                return json.loads(text)
            except:
                return {"raw": text}

    async def apply_config(self, config: Dict[str, Any]) -> bool:
        """Apply configuration via set_param endpoint.

        Accepts flat Cambium device_props keys (e.g. wirelessInterfaceSSID).
        Strips metadata keys and delegates to _apply_config_settings_curl.
        """
        try:
            if self.is_full_config_export(config):
                logger.error(
                    "Cambium native field exports must use interface-bound config_import"
                )
                return False
            # Strip metadata keys
            props = {k: v for k, v in config.items()
                     if not k.startswith("_") and k not in ("device_props", "template_props")}

            # If config is already wrapped in device_props, unwrap it
            if "device_props" in config and isinstance(config["device_props"], dict):
                props = config["device_props"]

            if not props:
                logger.warning(f"No config properties to apply on {self.ip}")
                return True

            return await self._apply_config_settings_curl(self._with_sm_policy(props))

        except Exception as e:
            logger.error(f"Failed to apply config: {e}")
            return False

    async def apply_mode_config(self, config: Dict[str, Any]) -> bool:
        """Apply a rendered mode config through Cambium's native importer.

        Cambium's exported ``device_props`` payloads are accepted by
        ``config_import`` but are rejected by the smaller ``set_param`` API on
        ePMP-AX hardware.  Mode templates are rendered in memory, written to a
        permission-restricted temporary JSON file, imported, and then read
        back through the existing fail-closed verifier.
        """
        native_import = bool(
            self.interface and isinstance(config.get("device_props"), dict)
        )
        if not native_import:
            success = await self.apply_config(config)
        else:
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".json", prefix="cambium_mode_", delete=False
                ) as config_file:
                    json.dump(config, config_file)
                    config_file.flush()
                    temp_path = config_file.name
                success = await self.apply_config_file(temp_path)
            except Exception as e:
                logger.error(f"Failed to stage Cambium mode config: {e}")
                return False
            finally:
                if temp_path:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass

        if not success:
            return False

        if native_import:
            # A Cambium native import can restart the management service when
            # the radio role changes.  Do not read through the old session or
            # fail while the device is between web-server states.
            if not await self.wait_for_reboot(timeout=120):
                logger.error(
                    f"Cambium device did not become login-ready after mode import on {self.ip}"
                )
                return False

        applied_props = self._last_applied_config or {}
        verification = await self.verify_config(
            expected_values=self._mode_verification_values(applied_props)
        )
        if verification is not True:
            logger.error(
                f"Cambium mode config verification did not pass on {self.ip}"
            )
            return False
        return True

    @classmethod
    def _mode_verification_values(cls, props: Dict[str, Any]) -> Dict[str, Any]:
        """Select mode fields that must survive a native import.

        Cambium devices can clamp transmit power to the country and hardware
        limit during an import.  The read-back value is therefore not a stable
        mode-application assertion.  Keep all other safe scalar properties,
        including the PTP role and injected identity fields, fail-closed.
        """
        normalized_by_device = frozenset(("wirelessInterfaceTXPower",))
        return {
            key: value
            for key, value in cls._verification_values(props).items()
            if key not in normalized_by_device
        }

    @classmethod
    def _field_export_verification_values(
        cls, props: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Select fleet-policy and role fields for a full-export read-back."""
        return ownership_expected_values(cls.FIELD_OWNERSHIP, cls._scalar_props(props))

    async def apply_config_file(self, config_path: str) -> bool:
        """Apply configuration from JSON file.

        For Cambium devices, this uploads the config file as a restore operation.
        Credentials are NOT updated here — connect() handles credential rotation.
        """
        try:
            config_file = Path(config_path)
            if not config_file.exists():
                logger.error(f"Config file not found: {config_path}")
                return False

            is_full_export = False
            if config_file.suffix.lower() == ".json":
                with config_file.open("r", encoding="utf-8") as handle:
                    is_full_export = self.is_full_config_export(json.load(handle))

            if is_full_export and not self.interface:
                logger.error(
                    "Cambium native field exports require an interface-bound config_import"
                )
                return False

            # Use curl-based restore when interface binding is needed
            if self.interface:
                success = await self._apply_config_file_curl(config_path)
            else:
                # Read and apply via aiohttp
                with open(config_file, "r") as f:
                    config = json.load(f)
                success = await self.apply_config(config)

            # Don't update self.credentials here — the password change from
            # the config template may not take effect immediately. The connect()
            # method has credential rotation that will try both default and
            # custom passwords, so let it figure out which one works.
            return success

        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in config file {config_path}: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to apply config file: {e}")
            return False

    async def _apply_config_file_curl(self, config_path: str) -> bool:
        """Apply config file using curl with interface binding.

        Handles both:
        - JSON config files: Parsed and applied via API endpoints
        - TAR archives: Restored via LuCI flashops endpoint
        """
        config_file = Path(config_path)

        # Check file type and route appropriately
        if config_file.suffix.lower() == '.json':
            return await self._apply_json_config_curl(config_path)
        else:
            return await self._apply_tar_config_curl(config_path)

    async def _apply_json_config_curl(self, config_path: str) -> bool:
        """Apply JSON config file via config_import endpoint.

        CONFIRMED via browser HAR capture (2026-01-28):
        - POST /admin/config_import as multipart/form-data
        - Fields: skipIllegal=1, image=@file.json
        - Response: {"success":1,"filepath":"/tmp/uploaded_file","err":""}
        - Then poll get_param with act=status&applyStatusNeeded=true
        - Apply is done when response contains template_props.applyFinished=1

        See docs/cambium-config.md for full reference.
        """
        temporary_path = None
        try:
            if not self._stok:
                logger.error(f"No stok available for config_import on {self.ip}")
                return False

            import_path = config_path
            config_data = None
            if Path(config_path).suffix.lower() == ".json":
                with open(config_path, "r", encoding="utf-8") as config_file:
                    config_data = json.load(config_file)
                original_config = copy.deepcopy(config_data)
                if isinstance(config_data.get("device_props"), dict):
                    config_data["device_props"] = self._with_sm_policy(config_data["device_props"])
                else:
                    config_data = self._with_sm_policy(config_data)
                if self.is_full_config_export(config_data) or config_data != original_config:
                    if not self.interface:
                        logger.error(
                            "Cambium native field exports require an interface-bound config_import"
                        )
                        return False
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".json", prefix="cambium_field_export_", delete=False
                    ) as prepared_file:
                        json.dump(config_data, prepared_file)
                        prepared_file.flush()
                        temporary_path = prepared_file.name
                    try:
                        os.chmod(temporary_path, 0o600)
                    except OSError:
                        pass
                    import_path = temporary_path

            config_import_url = (
                f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/config_import"
            )

            logger.info(f"Uploading JSON config to {self.ip} via config_import: {config_path}")

            # Upload the JSON file with skipIllegal=1
            cmd = [
                "curl", "-s", "-k", "-m", "30",
                "--interface", self.interface,
                "-b", self._cookie_file,
                "-X", "POST",
                "-F", "skipIllegal=1",
                "-F", f"image=@{import_path};type=application/json",
                config_import_url,
            ]

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()

            if proc.returncode != 0:
                logger.error(
                    f"config_import curl failed: rc={proc.returncode}, "
                    f"stderr={stderr.decode() if stderr else ''}"
                )
                return False

            response = stdout.decode("utf-8", errors="ignore")
            logger.info("config_import returned a response from the device")

            # Check upload success
            try:
                resp_data = json.loads(response)
                success_val = resp_data.get("success")
                if success_val != 1 and success_val != "1":
                    err = resp_data.get("err", "")
                    logger.error(
                        "config_import failed on %s: success=%s, error_present=%s",
                        self.ip,
                        success_val,
                        bool(err),
                    )
                    return False
            except json.JSONDecodeError:
                logger.error("config_import returned a non-JSON response")
                return False

            logger.info(f"Config uploaded to {self.ip}, waiting for apply to finish...")

            # Poll for applyFinished
            applied = await self._poll_config_apply_status()
            if applied:
                logger.info(f"Configuration applied successfully on {self.ip}")
                # Store that we applied a config (for verification)
                try:
                    if config_data is None:
                        with open(config_path, "r", encoding="utf-8") as f:
                            config_data = json.load(f)
                    # Extract flat keys for verification
                    if "device_props" in config_data:
                        flat_keys = config_data["device_props"]
                    else:
                        flat_keys = {k: v for k, v in config_data.items()
                                     if not k.startswith("_")}
                    if self.is_full_config_export(config_data):
                        self._last_applied_config = self._field_export_verification_values(
                            flat_keys
                        )
                    else:
                        self._last_applied_config = flat_keys
                except Exception:
                    pass
            else:
                logger.error(f"Config apply did not finish on {self.ip}")

            return applied

        except Exception as e:
            logger.error(f"Failed to apply JSON config via config_import: {e}")
            return False
        finally:
            if temporary_path:
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass

    async def _poll_config_apply_status(self, timeout: int = 60, interval: float = 3.0) -> bool:
        """Poll get_param until config apply finishes.

        After config_import, the device applies config asynchronously.
        Poll with act=status&applyStatusNeeded=true until the response
        contains template_props.applyFinished == 1.

        CONFIRMED via HAR capture: the UI polls this same way.
        """
        get_param_url = (
            f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/get_param"
        )

        elapsed = 0.0
        while elapsed < timeout:
            cmd = [
                "curl", "-s", "-k", "-m", "10",
                "--interface", self.interface,
                "-b", self._cookie_file,
                "-X", "POST",
                "-H", "Content-Type: application/x-www-form-urlencoded",
                "-d", "act=status&applyStatusNeeded=true&debug=true",
                get_param_url,
            ]

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()

            if proc.returncode == 0:
                try:
                    resp = json.loads(stdout.decode("utf-8", errors="ignore"))
                    template_props = resp.get("template_props", {})
                    if template_props.get("applyFinished") == 1:
                        logger.info(f"Config apply finished on {self.ip} after {elapsed:.0f}s")
                        return True
                    # Log progress
                    initiator = resp.get("device_props", {}).get("initiatorState", {})
                    if isinstance(initiator, dict) and initiator.get("import"):
                        logger.debug(f"Config import still in progress on {self.ip}...")
                except (json.JSONDecodeError, KeyError):
                    pass

            await asyncio.sleep(interval)
            elapsed += interval

        logger.error(f"Config apply timed out after {timeout}s on {self.ip}")
        return False

    # Keys that cannot be set via set_param (read-only, table types, certificates)
    _SKIP_KEYS_SUFFIXES = (
        "Table", "Certificate", "Pem",
        "MacAddress", "SerialNumber",
    )
    _SKIP_KEYS_PREFIXES = (
        # Read-only system/hardware info
        "cambiumCurrent", "cambiumConnected", "cambiumEffective",
        "cambiumSystem", "cambiumHardware", "cambiumLicense",
        # Counters and statistics
        "sysUpTime", "ethTx", "ethRx", "wireless80211",
    )
    _SKIP_KEYS_EXACT = frozenset({
        # Read-only firmware/system info
        "cambiumCurrentuImageVersion", "cambiumCurrentuImageIVersion",
        "cambiumCurrentuImageDate", "cambiumCurrentuImageIDate",
        # Certificate blobs
        "uhttpdMainPem", "wirelessRadiusUser1Certificate",
        "wirelessRadiusUser2Certificate",
        # Hardware identifiers
        "systemConfigSWLockBit", "systemConfigHWLockBit",
        "cambiumDeviceMode", "cambiumDeviceType",
        # Network state (DHCP-assigned, not settable directly)
        "networkInterfaceIPMethod",
    })
    # Essential provisioning keys — used as fallback if full config set fails
    _ESSENTIAL_KEYS = (
        "wirelessInterfaceSSID", "snmpSystemName", "systemConfigDeviceName",
        "admin_password", "wirelessInterfaceEncryptionKey",
        "crashReporterEnable",
    )

    def _filter_settable_props(self, props: dict) -> dict:
        """Filter out keys that cannot be set via set_param.

        Removes:
        - Table keys (value is list/dict, or key ends with 'Table')
        - Certificate/PEM/MAC/serial keys
        - Known read-only prefixes (cambiumCurrent*, cambiumConnected*, etc.)
        - Known read-only exact keys
        - Keys with None values
        """
        filtered = {}
        skipped = []
        for key, value in props.items():
            # Skip None values
            if value is None:
                skipped.append(key)
                continue
            # Skip table/complex values (lists, dicts)
            if isinstance(value, (list, dict)):
                skipped.append(key)
                continue
            # Skip known suffixes
            if any(key.endswith(s) for s in self._SKIP_KEYS_SUFFIXES):
                skipped.append(key)
                continue
            # Skip known read-only prefixes
            if any(key.startswith(p) for p in self._SKIP_KEYS_PREFIXES):
                skipped.append(key)
                continue
            # Skip known read-only keys
            if key in self._SKIP_KEYS_EXACT:
                skipped.append(key)
                continue
            filtered[key] = value

        if skipped:
            logger.info(f"Filtered {len(skipped)} non-settable keys: {skipped[:15]}{'...' if len(skipped) > 15 else ''}")

        return filtered

    async def _apply_config_settings_curl(self, config_props: dict) -> bool:
        """Apply config properties via set_param endpoint.

        Wraps flat key/value pairs into the device_props format and POSTs
        to /admin/set_param as form-encoded data. No reboot required.

        Non-settable keys (tables, certificates, read-only) are filtered
        out automatically before sending.

        If the full property set fails, retries with only essential
        provisioning keys (SSID, hostname, device name, password).

        Args:
            config_props: Flat dict of Cambium device_props keys to values.

        Returns:
            True if set_param returned success.
        """
        if not self._stok:
            logger.error(f"No stok available for set_param on {self.ip}")
            return False

        if not config_props:
            logger.warning(f"No config properties to apply on {self.ip}")
            return True

        # Filter out non-settable keys
        settable = self._filter_settable_props(config_props)
        if not settable:
            logger.warning(f"All config properties were filtered out on {self.ip}")
            return True

        logger.info(f"Sending {len(settable)} settable properties (from {len(config_props)} total)")

        success = await self._send_set_param(settable)
        if success:
            return True

        # Fallback: retry with only essential provisioning keys
        essential = {k: v for k, v in settable.items() if k in self._ESSENTIAL_KEYS}
        if essential and len(essential) < len(settable):
            logger.warning(
                f"Full config set failed ({len(settable)} keys). "
                f"Retrying with {len(essential)} essential keys: {list(essential.keys())}"
            )
            success = await self._send_set_param(essential)
            if success:
                logger.info(f"Essential-only config applied on {self.ip}")
                return True
            logger.error(f"Essential-only config also failed on {self.ip}")

        return False

    async def _send_set_param(self, props: dict) -> bool:
        """Send a set_param request with the given properties.

        Writes the form data to a temp file to handle large payloads
        reliably, then POSTs via curl.

        Args:
            props: Flat dict of settable device_props keys to values.

        Returns:
            True if set_param returned success.
        """
        # Build the changed_elements JSON
        changed_elements = json.dumps({
            "device_props": props,
            "template_props": {"config_id": "0"},
        })

        form_data = f"changed_elements={urllib.parse.quote(changed_elements)}&debug=true"

        set_param_url = f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/set_param"
        logger.info(f"POST set_param to {self.ip} ({len(props)} keys, {len(form_data)} bytes)")

        proc, stdout, stderr = await self._run_curl_with_stdin_config(
            ["curl", "-s", "-k", "-m", "30", "--interface", self.interface,
             "-b", self._cookie_file, "-X", "POST", "-H",
             "Content-Type: application/x-www-form-urlencoded"],
            set_param_url, form_data=form_data,
        )

        if proc.returncode != 0:
            logger.error(
                "set_param curl failed: rc=%s, stderr_present=%s",
                proc.returncode,
                bool(stderr),
            )
            return False

        response = stdout.decode("utf-8", errors="ignore")

        # Check for success
        try:
            resp_data = json.loads(response)
            success_val = resp_data.get("success")
            if success_val == 1 or success_val == "1":
                logger.info(f"set_param succeeded on {self.ip} ({len(props)} keys)")
                # Store applied config for verification
                self._last_applied_config = dict(props)
                return True
            else:
                err = resp_data.get("err", "")
                logger.error(
                    f"set_param failed on {self.ip}: success={success_val}, "
                    f"error_present={bool(err)}"
                )
                return False
        except json.JSONDecodeError:
            # Non-JSON response — check for HTML error page
            if response.strip().startswith("<!DOCTYPE") or response.strip().startswith("<html"):
                logger.error(f"set_param returned HTML error page (session expired?)")
                return False
            # Some firmware returns plain text success
            if "success" in response.lower():
                self._last_applied_config = dict(props)
                return True
            logger.error("set_param returned a non-JSON response")
            return False

    async def _apply_tar_config_curl(self, config_path: str) -> bool:
        """Apply TAR archive config using curl with interface binding.

        Cambium ePMP devices use LuCI for config restore. The process requires:
        1. Login to get session cookies and stok token (or reuse existing)
        2. POST to flashops with archive file and restore button field

        The config file should be a tar archive (LuCI backup format).
        """
        import tempfile

        try:
            logger.info(f"Applying TAR config to {self.ip} via {self.interface}")

            # Reuse existing stok from connect() if available
            stok = self._stok
            if stok:
                logger.debug(f"Reusing existing stok for TAR config: {stok[:16]}...")
            else:
                # No existing session, need to login via curl
                logger.debug(f"No existing stok, logging in via curl for TAR config...")
                cookie_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
                cookie_path = cookie_file.name
                cookie_file.close()

                username = self.credentials.get("username", "admin")
                password = self.credentials.get("password", "admin")
                login_url = f"{self._base_url}/cgi-bin/luci"
                login_form = (
                    f"username={urllib.parse.quote(username, safe='')}"
                    f"&password={urllib.parse.quote(password, safe='')}"
                ).encode()

                proc = await asyncio.create_subprocess_exec(
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-c", cookie_path, "-b", cookie_path,
                    "-X", "POST",
                    "--data-binary", "@-",
                    login_url,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await proc.communicate(login_form)

                if proc.returncode != 0:
                    logger.error(f"Login failed: {stderr.decode()}")
                    return False

                response = stdout.decode("utf-8", errors="ignore")
                try:
                    match = re.search(r'"stok":"([^"]+)"', response)
                    if match:
                        stok = match.group(1)
                        self._stok = stok  # Save for future use
                except Exception:
                    pass

                if not stok:
                    logger.error("Failed to get stok token from the device")
                    return False

                logger.debug(f"Got new stok: {stok[:16]}...")

            # POST config to flashops
            url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/system/flashops"

            proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-m", "60",
                "--interface", self.interface,
                "-X", "POST",
                "-F", f"archive=@{config_path}",
                "-F", "restore=Upload archive...",
                url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()

            if proc.returncode == 0:
                response = stdout.decode("utf-8", errors="ignore")
                logger.debug("Config restore returned a response")

                # Check for success - LuCI shows "Rebooting" or "Changes applied" on success
                if "Rebooting" in response or "Changes applied" in response:
                    logger.info(f"Configuration applied to {self.ip} via {self.interface} - device rebooting")
                    return True

                # Check for error indicators
                if "error" in response.lower() or "failed" in response.lower():
                    if "session_expired" in response.lower():
                        logger.error(f"Config restore failed: session expired")
                    else:
                        logger.error("Config restore failed: device reported an error")
                    return False

                # Accept HTML response as likely success (page reload)
                if "<!DOCTYPE" in response or "<html" in response:
                    logger.info(f"Configuration applied to {self.ip} via {self.interface}")
                    return True

                logger.info(f"Configuration applied to {self.ip} via {self.interface}")
                return True
            else:
                logger.error(
                    "Config restore curl failed: rc=%s, stderr_present=%s",
                    proc.returncode,
                    bool(stderr),
                )
                return False

        except Exception as e:
            logger.error(f"Failed to apply TAR config via curl: {e}")
            return False

    async def restore_config(self, backup_data: bytes) -> bool:
        """Restore configuration from backup."""
        if not self._session:
            raise RuntimeError("Not connected")

        try:
            if not self._use_cgi:
                url = f"{self._base_url}{self.API_ENDPOINTS['restore']}"
                data = aiohttp.FormData()
                data.add_field("file", backup_data, filename="config.backup")

                headers = self._get_auth_headers()
                del headers["Content-Type"]

                async with self._session.post(url, headers=headers, data=data) as response:
                    return response.status in (200, 201, 202)
            else:
                url = f"{self._base_url}/cgi-bin/restore.cgi"
                data = aiohttp.FormData()
                data.add_field("file", backup_data, filename="config.backup")

                async with self._session.post(url, data=data) as response:
                    return response.status in (200, 201, 202)

        except Exception as e:
            logger.error(f"Failed to restore config: {e}")
            return False

    async def upload_firmware(self, firmware_path: str, bank: Optional[int] = None) -> bool:
        """Upload firmware to the device.

        Cambium ePMP uses different endpoint sequences by device family and
        bank-update pass:

        - First pass (bank in {None, 1}): POST local_upload_image, then poll
          get_upload_status until status=7. Suitable for the initial flash
          where the device's inactive bank is the destination.

        - Second pass (bank == 2): POST upload_sw_image_local, then explicitly
          trigger the upgrade via upgrade_sw_image_local
          (body: type=device&debug=true), then poll get_upgrade_status with
          the same body. Required to actually flash the alternate bank after
          a prior bank-swap reboot — the first-pass endpoint silently no-ops
          in that state.

        The endpoint that exists depends on the running firmware, not the
        model or the pass: 5.11.1 units used upload_sw_image_local in two
        captures, and an ePMP 4518 at 5.10.4 answered 404 on it. The handler
        picks the endpoint for the running firmware, then tries the other.

        Endpoint sets are hardware-confirmed; see docs/cambium-config.md.
        """
        try:
            firmware_file = Path(firmware_path)
            if not firmware_file.exists():
                logger.error(f"Firmware file not found: {firmware_path}")
                return False

            logger.info(f"Uploading firmware {firmware_file.name} to {self.ip}... (bank={bank})")

            # Use curl when interface binding is needed (VLAN mode)
            if self.interface:
                # The radio always flashes its inactive bank; the pass number
                # only exists to fill both banks. Which upload endpoint exists
                # depends on the running firmware (bench evidence):
                #   5.11.1 (Force 300-25, two captures): upload_sw_image_local
                #   5.10.4 (ePMP 4518 workflow.har, 2026-09-02): the UI used
                #   local_upload_image + get_upload_status; the provisioner's
                #   upload_sw_image_local attempt answered 404 the same day.
                # Try the endpoint the running firmware should have, then the
                # other one.
                if self._running_firmware_uses_explicit_upgrade():
                    order = (self._upload_firmware_curl_alt_bank, self._upload_firmware_curl)
                else:
                    order = (self._upload_firmware_curl, self._upload_firmware_curl_alt_bank)
                for index, uploader in enumerate(order):
                    if await uploader(firmware_path):
                        return True
                    if index == 0:
                        logger.warning(
                            "Firmware upload via %s failed on %s; trying the other endpoint",
                            "explicit upgrade" if uploader is self._upload_firmware_curl_alt_bank else "legacy first-pass",
                            self.ip,
                        )
                return False

            # Use aiohttp when no interface binding needed
            if not self._session:
                raise RuntimeError("Not connected")

            if not self._use_cgi:
                url = f"{self._base_url}{self.API_ENDPOINTS['firmware']}"
            else:
                url = f"{self._base_url}{self.CGI_ENDPOINTS['firmware']}"

            with open(firmware_file, "rb") as f:
                data = aiohttp.FormData()
                data.add_field(
                    "file",
                    f,
                    filename=firmware_file.name,
                    content_type="application/octet-stream"
                )

                headers = self._get_auth_headers()
                if "Content-Type" in headers:
                    del headers["Content-Type"]

                async with self._session.post(
                    url,
                    headers=headers,
                    data=data,
                    timeout=aiohttp.ClientTimeout(total=600)  # 10 min for large files
                ) as response:
                    if response.status in (200, 201, 202):
                        logger.info(f"Firmware uploaded to {self.ip}")
                        return True
                    else:
                        text = await response.text()
                        logger.error(f"Firmware upload failed: {response.status} - {text}")
                        return False

        except Exception as e:
            logger.error(f"Failed to upload firmware: {e}")
            return False

    async def _upload_firmware_curl(self, firmware_path: str) -> bool:
        """Upload firmware using curl with interface binding.

        For Cambium ePMP devices in VLAN mode, we need to bind to the specific
        VLAN interface. This uses the LuCI sysupgrade endpoint.
        """
        import tempfile

        try:
            firmware_file = Path(firmware_path)
            logger.info(f"Uploading firmware {firmware_file.name} to {self.ip} via {self.interface}")

            # Track which cookie file to use
            cookie_path = None

            # Reuse existing stok from connect() if available
            stok = self._stok
            if stok:
                logger.debug("Reusing firmware upload session")
                cookie_path = self._cookie_file  # Use cookie file from connect()
            else:
                # No existing session, need to login via curl
                logger.debug(f"No existing stok, logging in via curl for firmware upload...")
                cookie_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
                cookie_path = cookie_file.name
                cookie_file.close()

                username = self.credentials.get("username", "admin")
                password = self.credentials.get("password", "admin")
                login_url = f"{self._base_url}/cgi-bin/luci"
                login_form = (
                    f"username={urllib.parse.quote(username, safe='')}"
                    f"&password={urllib.parse.quote(password, safe='')}"
                ).encode()

                proc = await asyncio.create_subprocess_exec(
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-c", cookie_path, "-b", cookie_path,
                    "-X", "POST",
                    "--data-binary", "@-",
                    login_url,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await proc.communicate(login_form)

                if proc.returncode != 0:
                    logger.error(f"Login failed: {stderr.decode()}")
                    return False

                response = stdout.decode("utf-8", errors="ignore")
                try:
                    match = re.search(r'"stok":"([^"]+)"', response)
                    if match:
                        stok = match.group(1)
                        self._stok = stok  # Save for future use
                except Exception:
                    pass

                if not stok:
                    logger.error(f"Failed to get stok token for firmware upload")
                    return False

                logger.debug("Firmware upload session established")
                self._cookie_file = cookie_path

            # Upload firmware to local_upload_image endpoint (confirmed from Cambium web UI)
            # Field name is "image", not "file"
            url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/local_upload_image"

            # Build curl command with cookies - LuCI requires both stok AND session cookies
            curl_args = [
                "curl", "-s", "-k", "-m", "600",  # 10 min timeout for large files
                "--interface", self.interface,
                "-w", "\n%{http_code}",
                "-X", "POST",
                "-F", f"image=@{firmware_path}",
            ]
            if cookie_path:
                curl_args.extend(["-b", cookie_path])
            proc, stdout, stderr = await self._run_curl_with_stdin_config(
                curl_args, url,
            )

            if proc.returncode == 0:
                response_body, http_status = self._split_curl_http_response(stdout)
                if http_status is None or not 200 <= http_status < 300:
                    logger.error("Firmware upload returned HTTP %r", http_status)
                    return False
                response = response_body.decode("utf-8", errors="ignore")
                logger.info(
                    "Firmware upload returned HTTP %s (%s-byte body)",
                    http_status,
                    len(response_body),
                )
                application_success = self._curl_application_success(
                    "Firmware upload",
                    response_body,
                )
                if application_success is False:
                    logger.error("Firmware upload was rejected by the device")
                    return False

                # Check for error indicators
                if "error" in response.lower() and "success" not in response.lower():
                    logger.error("Firmware upload response reported an error")
                    return False

                # Poll upload status until ready
                logger.info(f"Firmware uploaded, polling status...")
                ready = await self._poll_upload_status_curl(stok, cookie_file=cookie_path)

                if ready:
                    logger.info(f"Firmware ready on {self.ip} via {self.interface}")
                    return True
                logger.error(
                    "Firmware upload was not confirmed ready; refusing to reboot"
                )
                return False
            else:
                # The fallback uploader and final logout share this session.
                # A transfer failure must not delete their authentication cookie.
                # disconnect() owns cleanup after the whole operation ends.
                logger.error(
                    "Firmware upload curl failed: exit=%s, stderr_present=%s",
                    proc.returncode, bool(stderr),
                )
                return False

        except Exception as e:
            logger.error(f"Failed to upload firmware via curl: {e}")
            return False

    async def _upload_firmware_curl_alt_bank(self, firmware_path: str) -> bool:
        """Upload firmware with the explicit upload-and-upgrade sequence.

        Force-series FW2 and ePMP AX both send ``type=device&debug=true``.
        A 2026-08-24 AX HAR capture confirmed this sequence through status 7.
        """
        import tempfile

        try:
            firmware_file = Path(firmware_path)
            debug_value = "true"
            logger.info(
                f"Uploading firmware {firmware_file.name} to {self.ip} via {self.interface} "
                f"(alt-bank path)"
            )

            cookie_path = None
            stok = self._stok
            if stok:
                logger.debug("Reusing the existing session for alt-bank upload")
                cookie_path = self._cookie_file
            else:
                logger.debug("No existing stok, logging in via curl for alt-bank upload...")
                cookie_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
                cookie_path = cookie_file.name
                cookie_file.close()

                username = self.credentials.get("username", "admin")
                password = self.credentials.get("password", "admin")
                login_url = f"{self._base_url}/cgi-bin/luci"

                login_form = (
                    f"username={urllib.parse.quote(username, safe='')}"
                    f"&password={urllib.parse.quote(password, safe='')}"
                )
                proc, stdout, stderr = await self._run_curl_with_stdin_config(
                    [
                        "curl", "-s", "-k", "-m", "10",
                        "--interface", self.interface,
                        "-c", cookie_path, "-b", cookie_path,
                        "-X", "POST",
                    ],
                    login_url,
                    form_data=login_form,
                )
                if proc.returncode != 0:
                    logger.error("Cambium login curl failed with exit %s", proc.returncode)
                    return False
                response = stdout.decode("utf-8", errors="ignore")
                match = re.search(r'"stok":"([^"]+)"', response)
                if match:
                    stok = match.group(1)
                    self._stok = stok
                if not stok:
                    logger.error("Failed to get stok token for alt-bank upload")
                    return False

            # Step 1: POST firmware to upload_sw_image_local (multipart, field name "image")
            upload_url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/upload_sw_image_local"
            curl_args = [
                "curl", "-s", "-k", "-m", "600",
                "--interface", self.interface,
                "-w", "\n%{http_code}",
                "-X", "POST",
                "-H", "cache-control: no-cache",
                "-F", f"image=@{firmware_path}",
            ]
            if cookie_path:
                curl_args.extend(["-b", cookie_path])
            proc, stdout, stderr = await self._run_curl_with_stdin_config(
                curl_args,
                upload_url,
            )
            if proc.returncode != 0:
                logger.error("Alt-bank upload curl failed with exit %s", proc.returncode)
                return False
            upload_body, upload_status = self._split_curl_http_response(stdout)
            if upload_status is None or not 200 <= upload_status < 300:
                logger.error("Alt-bank upload returned HTTP %r", upload_status)
                return False
            upload_resp = upload_body.decode("utf-8", errors="ignore")
            logger.info(
                "Alt-bank upload returned HTTP %s (%s-byte body)",
                upload_status,
                len(upload_body),
            )
            application_success = self._curl_application_success(
                "Alt-bank upload",
                upload_body,
            )
            if application_success is False:
                logger.error("Alt-bank upload was rejected by the device")
                return False
            if "error" in upload_resp.lower() and "success" not in upload_resp.lower():
                logger.error("Alt-bank upload response reported an error")
                return False

            # Step 2: trigger upgrade via upgrade_sw_image_local (form body: type=device&debug=true)
            upgrade_url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/upgrade_sw_image_local"
            curl_args = [
                "curl", "-s", "-k", "-m", "30",
                "--interface", self.interface,
                "-w", "\n%{http_code}",
                "-X", "POST",
                "-H", "cache-control: no-cache",
                "-H", "X-Requested-With: XMLHttpRequest",
                "-H", "Content-Type: application/x-www-form-urlencoded; charset=UTF-8",
                "-d", f"type=device&debug={debug_value}",
            ]
            if cookie_path:
                curl_args.extend(["-b", cookie_path])
            proc, stdout, stderr = await self._run_curl_with_stdin_config(
                curl_args,
                upgrade_url,
            )
            if proc.returncode != 0:
                logger.error(
                    "upgrade_sw_image_local curl failed with exit %s",
                    proc.returncode,
                )
                return False
            upgrade_body, upgrade_status = self._split_curl_http_response(stdout)
            if upgrade_status is None or not 200 <= upgrade_status < 300:
                self._curl_application_success(
                    "upgrade_sw_image_local",
                    upgrade_body,
                )
                logger.error("upgrade_sw_image_local returned HTTP %r", upgrade_status)
                return False
            logger.info(
                "upgrade_sw_image_local returned HTTP %s (%s-byte body)",
                upgrade_status,
                len(upgrade_body),
            )
            application_success = self._curl_application_success(
                "upgrade_sw_image_local",
                upgrade_body,
            )
            if application_success is False:
                logger.error("upgrade_sw_image_local was rejected by the device")
                return False

            # Step 3: poll get_upgrade_status (same form body) until done
            ready = await self._poll_upgrade_status_curl(
                stok,
                cookie_file=cookie_path,
                debug_value=debug_value,
            )
            if ready:
                logger.info(f"Alt-bank firmware ready on {self.ip}")
                return True
            logger.error(
                "Alt-bank firmware upgrade was not confirmed ready; refusing to reboot"
            )
            return False

        except Exception as e:
            logger.error(f"Failed to upload firmware to alt bank via curl: {e}")
            return False

    async def _poll_upgrade_status_curl(
        self,
        stok: str,
        timeout: int = 300,
        cookie_file: Optional[str] = None,
        debug_value: str = "true",
    ) -> bool:
        """Poll /admin/get_upgrade_status (alt-bank path) until upgrade is ready.

        Mirrors _poll_upload_status_curl but uses the get_upgrade_status
        endpoint with the form body the device expects.
        """
        import time as _time
        start_time = _time.time()
        url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/get_upgrade_status"
        last_observation = None

        while _time.time() - start_time < timeout:
            try:
                curl_args = [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-w", "\n%{http_code}",
                    "-X", "POST",
                    "-H", "cache-control: no-cache",
                    "-H", "X-Requested-With: XMLHttpRequest",
                    "-H", "Content-Type: application/x-www-form-urlencoded; charset=UTF-8",
                    "-d", f"type=device&debug={debug_value}",
                ]
                if cookie_file:
                    curl_args.extend(["-b", cookie_file])
                proc, stdout, _ = await self._run_curl_with_stdin_config(
                    curl_args,
                    url,
                )
                if proc.returncode != 0:
                    observation = ("curl_exit", proc.returncode)
                    if observation != last_observation:
                        logger.info("Cambium alt-bank status poll: curl exit=%s", proc.returncode)
                        last_observation = observation
                    await asyncio.sleep(2)
                    continue

                response_body, http_status = self._split_curl_http_response(stdout)
                if http_status is None or not 200 <= http_status < 300:
                    logger.error("Cambium alt-bank status poll returned HTTP %r", http_status)
                    return False

                if not response_body:
                    observation = ("empty",)
                    if observation != last_observation:
                        logger.info("Cambium alt-bank status poll: empty response")
                        last_observation = observation
                else:
                    response = response_body.decode("utf-8", errors="ignore")
                    try:
                        data = json.loads(response)
                        summary = (
                            data.get("status"),
                            data.get("success"),
                            data.get("percent"),
                            data.get("progress"),
                            data.get("error"),
                        )
                        observation = ("json",) + summary
                        if observation != last_observation:
                            logger.info(
                                "Cambium alt-bank status: status=%r success=%r "
                                "percent=%r progress=%r error=%r",
                                *summary,
                            )
                            last_observation = observation
                        if data.get("status") == 7:
                            logger.info("Alt-bank upgrade complete (status=7)")
                            return True
                        if data.get("success") == 1 and data.get("status") in (7, "complete", "ready"):
                            return True
                        if data.get("percent") == 100 or data.get("progress") == 100:
                            return True
                        if data.get("error") and data.get("error") != 0:
                            logger.error("Cambium alt-bank status error: %r", data.get("error"))
                            return False
                        logger.debug(f"Alt-bank upgrade in progress (status={data.get('status', '?')})")
                    except json.JSONDecodeError:
                        observation = ("non_json", len(response_body))
                        if observation != last_observation:
                            logger.info(
                                "Cambium alt-bank status poll: non-JSON response (%s bytes)",
                                len(response_body),
                            )
                            last_observation = observation
                        return False
                await asyncio.sleep(2)
            except Exception as e:
                logger.debug(f"Upgrade status poll error: {e}")
                await asyncio.sleep(2)

        logger.warning(f"Upgrade status poll timed out after {timeout}s")
        return False

    async def _poll_upload_status_curl(self, stok: str, timeout: int = 300, cookie_file: Optional[str] = None) -> bool:
        """Poll /admin/get_upload_status until firmware is ready.

        Args:
            stok: Session token
            timeout: Max seconds to wait
            cookie_file: Path to cookie file for session auth

        Returns:
            True if firmware is ready, False if timeout or error
        """
        import time
        start_time = time.time()
        url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/get_upload_status"
        last_observation = None

        while time.time() - start_time < timeout:
            try:
                # Build curl command with optional cookies
                curl_args = [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-w", "\n%{http_code}",
                    "-X", "POST",
                    "-d", "",
                ]
                if cookie_file:
                    curl_args.extend(["-b", cookie_file])
                curl_args.append(url)

                proc = await asyncio.create_subprocess_exec(
                    *curl_args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()

                if proc.returncode != 0:
                    observation = ("curl_exit", proc.returncode)
                    if observation != last_observation:
                        logger.info("Cambium upload status poll: curl exit=%s", proc.returncode)
                        last_observation = observation
                    await asyncio.sleep(2)
                    continue

                response_body, http_status = self._split_curl_http_response(stdout)
                if http_status is None or not 200 <= http_status < 300:
                    logger.error("Cambium upload status poll returned HTTP %r", http_status)
                    return False

                if not response_body:
                    observation = ("empty",)
                    if observation != last_observation:
                        logger.info("Cambium upload status poll: empty response")
                        last_observation = observation
                else:
                    response = response_body.decode("utf-8", errors="ignore")

                    try:
                        data = json.loads(response)
                        summary = (
                            data.get("status"),
                            data.get("success"),
                            data.get("percent"),
                            data.get("progress"),
                            data.get("error"),
                        )
                        observation = ("json",) + summary
                        if observation != last_observation:
                            logger.info(
                                "Cambium upload status: status=%r success=%r "
                                "percent=%r progress=%r error=%r",
                                *summary,
                            )
                            last_observation = observation
                        # Status 7 = firmware unpacked and ready for reboot (confirmed from Cambium web UI)
                        if data.get("status") == 7:
                            logger.info(f"Firmware unpacked and ready (status=7)")
                            return True
                        # Also check legacy indicators
                        if data.get("success") == 1 and data.get("status") in (7, "complete", "ready"):
                            return True
                        if data.get("percent") == 100 or data.get("progress") == 100:
                            return True
                        # Check for error (error field > 0 indicates failure)
                        if data.get("error") and data.get("error") != 0:
                            logger.error("Cambium upload status error: %r", data.get("error"))
                            return False
                        # Log current status while waiting
                        current_status = data.get("status", "unknown")
                        logger.debug(f"Firmware unpack in progress (status={current_status})")
                    except json.JSONDecodeError:
                        observation = ("non_json", len(response_body))
                        if observation != last_observation:
                            logger.info(
                                "Cambium upload status poll: non-JSON response (%s bytes)",
                                len(response_body),
                            )
                            last_observation = observation
                        return False

                await asyncio.sleep(2)

            except Exception as e:
                logger.debug(f"Status poll error: {e}")
                await asyncio.sleep(2)

        logger.warning(f"Upload status poll timed out after {timeout}s")
        return False

    @staticmethod
    def _split_curl_http_response(stdout: bytes) -> Tuple[bytes, Optional[int]]:
        """Split a curl body from the trailing HTTP status written by ``-w``."""
        body, separator, status_text = stdout.rpartition(b"\n")
        if separator and re.fullmatch(rb"\d{3}", status_text.strip()):
            return body, int(status_text.strip())
        return stdout, None

    @staticmethod
    async def _run_curl_with_stdin_config(
        curl_args: list,
        url: str,
        form_data: Optional[str] = None,
    ):
        """Run curl without putting a session URL or form secret in argv."""
        def config_value(value: str) -> str:
            return (
                value.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r", "\\r")
                .replace("\n", "\\n")
            )

        config_lines = ['url = "{}"'.format(config_value(url))]
        if form_data is not None:
            config_lines.append(
                'data-binary = "{}"'.format(config_value(form_data))
            )
        config_input = ("\n".join(config_lines) + "\n").encode("utf-8")

        proc = await asyncio.create_subprocess_exec(
            *curl_args,
            "--config", "-",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate(config_input)
        return proc, stdout, stderr

    @staticmethod
    def _curl_application_success(operation: str, body: bytes) -> Optional[bool]:
        """Return a JSON endpoint's application success without logging its body."""
        try:
            data = json.loads(body.decode("utf-8", errors="ignore"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        if not isinstance(data, dict):
            return None

        success = data.get("success")
        logger.info(
            "%s application result: success=%r status=%r error=%r",
            operation,
            success,
            data.get("status"),
            data.get("error"),
        )
        if success is None:
            return None
        return success in (True, 1, "1")

    async def get_firmware_status(self) -> Dict[str, Any]:
        """Get firmware bank status."""
        try:
            if not self._use_cgi:
                return await self._api_get(self.API_ENDPOINTS["firmware_status"])
            else:
                text = await self._cgi_get("/cgi-bin/firmware_status.cgi")
                try:
                    return json.loads(text)
                except:
                    return {"raw": text}
        except Exception as e:
            logger.error(f"Failed to get firmware status: {e}")
            return {}

    async def get_firmware_banks(self) -> Dict[str, str]:
        """Get firmware versions for both banks.

        Returns:
            Dict with 'bank1', 'bank2', and 'active' keys.
        """
        result = {"bank1": "unknown", "bank2": "unknown", "active": 1}

        try:
            # Use get_param endpoint (POST) which has both bank versions
            # Requires form body: act=config_regular&debug=true
            if self._use_cgi and self._stok:
                url = f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/get_param"
                cmd = [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-X", "POST",
                    "-H", "Content-Type: application/x-www-form-urlencoded",
                    "-d", "act=config_regular&debug=true",
                ]
                if self._cookie_file:
                    cmd.extend(["-b", self._cookie_file])
                cmd.append(url)
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()

                if stdout:
                    text = stdout.decode()
                    if not text.strip().startswith('<!DOCTYPE'):
                        try:
                            data = json.loads(text)
                            # Response wraps config in device_props
                            props = data.get("device_props", data)
                            # Log all version-related keys for debugging
                            version_keys = [k for k in props.keys() if 'version' in k.lower() or 'image' in k.lower()]
                            logger.debug(f"get_param version keys: {version_keys}")
                            for key in version_keys:
                                logger.debug(f"  {key} = {props.get(key)}")

                            # cambiumCurrentuImageVersion = active bank
                            # cambiumCurrentuImageIVersion = inactive bank (I = Inactive)
                            active_ver = props.get("cambiumCurrentuImageVersion")
                            inactive_ver = props.get("cambiumCurrentuImageIVersion")

                            if active_ver:
                                result["bank1"] = active_ver
                                # Only use active version as fallback if inactive is truly not available
                                if inactive_ver and inactive_ver != active_ver:
                                    result["bank2"] = inactive_ver
                                    logger.info(f"Firmware banks: active={active_ver}, inactive={inactive_ver}")
                                elif inactive_ver:
                                    result["bank2"] = inactive_ver
                                    logger.info(f"Firmware banks: both at {active_ver}")
                                else:
                                    # Inactive version not available - don't assume it's the same
                                    result["bank2"] = "unknown"
                                    logger.warning(f"Firmware banks: active={active_ver}, inactive=unknown (not in API response)")
                                result["active"] = 1
                        except json.JSONDecodeError:
                            logger.debug(f"get_param not JSON")

            # Fallback: use get_info for active bank
            if result["bank1"] == "unknown":
                info = await self.get_info()
                if info.firmware_version:
                    result["bank1"] = info.firmware_version
                    result["bank2"] = info.firmware_version  # Assume same
                    logger.info(f"Using get_info fallback: {info.firmware_version}")

        except Exception as e:
            logger.error(f"Failed to get firmware banks: {e}")

        return result

    async def update_firmware(self, bank: Optional[int] = None) -> bool:
        """No-op for Cambium ePMP — flash write happens during upload_firmware().

        The upload_firmware() flow is:
        1. POST to local_upload_image (uploads firmware file)
        2. Poll get_upload_status until status=7 (flash write completes during polling)

        After this returns, the firmware is written to flash and ready.
        A reboot (from base.py) will boot into the new bank.
        """
        bank_str = f" (bank {bank})" if bank else ""
        logger.info(f"Firmware already written to flash on {self.ip}{bank_str}, ready for reboot")
        return True

    async def reboot(self) -> bool:
        """Reboot the device."""
        # Use curl when interface binding is needed
        if self.interface:
            return await self._reboot_curl()

        try:
            if not self._use_cgi:
                await self._api_post(self.API_ENDPOINTS["reboot"])
            else:
                await self._cgi_post(self.CGI_ENDPOINTS["reboot"])

            logger.info(f"Reboot initiated on {self.ip}")
            return True

        except aiohttp.ClientError:
            # Connection may drop immediately - this is expected
            logger.info(f"Reboot initiated on {self.ip} (connection closed)")
            return True
        except Exception as e:
            logger.error(f"Failed to reboot: {e}")
            return False

    async def _send_bare_reboot(self) -> None:
        """Send a reboot command without requiring a valid session.

        Used when device is in reset_has_been_done state — firmware was flashed
        but device never rebooted. Tries multiple reboot URL patterns since we
        may not have a valid stok.
        """
        reboot_urls = []
        # Try with existing stok if we have one
        if self._stok:
            reboot_urls.append(f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/reboot")
        # Try without stok (some firmware versions accept it)
        reboot_urls.append(f"{self._base_url}/cgi-bin/luci/admin/reboot")
        # Try the bare /reboot endpoint
        reboot_urls.append(f"{self._base_url}/reboot")

        for url in reboot_urls:
            try:
                curl_args = [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-X", "POST",
                    "-d", "debug=true",
                ]
                if self._cookie_file:
                    curl_args.extend(["-b", self._cookie_file])
                curl_args.append(url)

                proc = await asyncio.create_subprocess_exec(
                    *curl_args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
                    if stdout:
                        resp = stdout.decode("utf-8", errors="ignore")
                        logger.info(f"Bare reboot response from {url}: {resp[:200]}")
                        if '"success":1' in resp or "success" in resp.lower():
                            logger.info(f"Bare reboot succeeded via {url}")
                            return
                except asyncio.TimeoutError:
                    logger.info(f"Bare reboot request timed out for {url} (device may be rebooting)")
                    return
            except Exception as e:
                logger.debug(f"Bare reboot attempt failed for {url}: {e}")

        logger.warning(f"All bare reboot attempts failed for {self.ip} — device may need manual reboot")

    async def _reboot_curl(self) -> bool:
        """Reboot device using curl with interface binding."""
        import tempfile

        try:
            logger.info(f"Rebooting {self.ip} via {self.interface}")

            cookie_path = None  # Only set if we create a new login session below

            # Reuse existing stok from connect() if available
            stok = self._stok
            if stok:
                logger.debug(f"Reusing existing stok for reboot: {stok[:16]}...")
            else:
                # No existing session, need to login via curl
                logger.debug(f"No existing stok, logging in via curl for reboot...")
                cookie_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
                cookie_path = cookie_file.name
                cookie_file.close()

                username = self.credentials.get("username", "admin")
                password = self.credentials.get("password", "admin")
                login_url = f"{self._base_url}/cgi-bin/luci"

                login_form = (
                    f"username={urllib.parse.quote(username, safe='')}"
                    f"&password={urllib.parse.quote(password, safe='')}"
                )
                proc, stdout, stderr = await self._run_curl_with_stdin_config(
                    [
                        "curl", "-s", "-k", "-m", "10",
                        "--interface", self.interface,
                        "-c", cookie_path, "-b", cookie_path,
                        "-X", "POST",
                    ],
                    login_url,
                    form_data=login_form,
                )

                if proc.returncode != 0:
                    logger.error(f"Login failed for reboot: {stderr.decode()}")
                    return False

                response = stdout.decode("utf-8", errors="ignore")
                try:
                    match = re.search(r'"stok":"([^"]+)"', response)
                    if match:
                        stok = match.group(1)
                        self._stok = stok  # Save for future use
                except Exception:
                    pass

                if not stok:
                    logger.error(f"Failed to get stok for reboot")
                    return False

                logger.debug(f"Got new stok: {stok[:16]}...")

            # Trigger reboot via /admin/reboot endpoint (with debug=true as per browser)
            url = f"{self._base_url}/cgi-bin/luci/;stok={stok}/admin/reboot"

            curl_args = [
                "curl", "-s", "-k", "-m", "10",
                "--interface", self.interface,
                "-X", "POST",
                "-d", "debug=true",
            ]
            # Must pass session cookies — stok in URL alone is not sufficient
            if self._cookie_file:
                curl_args.extend(["-b", self._cookie_file])
            elif cookie_path:
                curl_args.extend(["-b", cookie_path])
            curl_args.append(url)

            proc = await asyncio.create_subprocess_exec(
                *curl_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
                if stdout:
                    response = stdout.decode("utf-8", errors="ignore")
                    logger.info(f"Reboot response: {response[:200]}")
            except asyncio.TimeoutError:
                # Expected - device is rebooting and drops connection
                logger.info(f"Reboot request timed out (expected — device is rebooting)")

            # Session will be invalid after reboot
            self._stok = None

            logger.info(f"Reboot initiated on {self.ip} via {self.interface}")
            return True

        except Exception as e:
            logger.error(f"Failed to reboot via curl: {e}")
            return False

    async def get_firmware_version(self) -> str:
        """Get current firmware version."""
        if not self._connected:
            await self.connect()

        info = await self.get_info()
        return info.firmware_version or "unknown"

    async def _get_link_speed(self) -> Optional[int]:
        """Get the current ethernet link speed in Mbps.

        Returns:
            Link speed in Mbps (e.g., 1000 for 1Gbps), or None if unable to detect.
        """
        if not self.interface:
            return None

        try:
            import platform
            system = platform.system()

            if system == "Linux":
                # Try reading from sysfs first (fastest)
                speed_path = f"/sys/class/net/{self.interface}/speed"
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "cat", speed_path,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, _ = await proc.communicate()
                    if proc.returncode == 0:
                        speed = int(stdout.decode().strip())
                        if speed > 0:
                            return speed
                except Exception:
                    pass

                # Fallback to ethtool
                proc = await asyncio.create_subprocess_exec(
                    "ethtool", self.interface,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()
                if proc.returncode == 0:
                    output = stdout.decode()
                    # Look for "Speed: 1000Mb/s" or similar
                    import re
                    match = re.search(r'Speed:\s*(\d+)Mb/s', output)
                    if match:
                        return int(match.group(1))

            elif system == "Darwin":
                # macOS: use networksetup or system_profiler
                # Try to get the hardware port name for the interface
                proc = await asyncio.create_subprocess_exec(
                    "networksetup", "-listallhardwareports",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()
                if proc.returncode == 0:
                    output = stdout.decode()
                    # Parse to find the hardware port for our interface
                    lines = output.split('\n')
                    hardware_port = None
                    for i, line in enumerate(lines):
                        if f"Device: {self.interface}" in line:
                            # Look back for Hardware Port line
                            for j in range(i-1, max(0, i-3), -1):
                                if "Hardware Port:" in lines[j]:
                                    hardware_port = lines[j].split("Hardware Port:")[1].strip()
                                    break
                            break

                    if hardware_port:
                        # Get media info
                        proc = await asyncio.create_subprocess_exec(
                            "networksetup", "-getMedia", hardware_port,
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.PIPE,
                        )
                        stdout, _ = await proc.communicate()
                        if proc.returncode == 0:
                            output = stdout.decode()
                            # Look for "1000baseT" or "100baseTX" etc
                            if "1000base" in output:
                                return 1000
                            elif "100base" in output:
                                return 100
                            elif "10base" in output:
                                return 10

                # Fallback: use ifconfig and check status
                proc = await asyncio.create_subprocess_exec(
                    "ifconfig", self.interface,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await proc.communicate()
                if proc.returncode == 0:
                    output = stdout.decode()
                    # Check media line for speed
                    if "1000baseT" in output or "1 Gb" in output:
                        return 1000
                    elif "100baseTX" in output or "100 Mb" in output:
                        return 100
                    elif "active" in output.lower():
                        # Link is up but speed unknown, assume 1Gbps
                        return 1000

        except Exception as e:
            logger.debug(f"Error getting link speed: {e}")

        return None

    async def wait_for_reboot(self, timeout: int = 180) -> bool:
        """Wait for device to come back online after reboot.

        Waits for:
        1. Ping response (device is network-reachable)
        2. Web server responding (HTTP layer up)
        3. Login-ready (not mid-upgrade or initializing)

        Uses interface-bound ping and curl for VLAN-isolated provisioning ports.
        HAR analysis shows normal reboot takes ~51 seconds.

        Args:
            timeout: Maximum time to wait in seconds (default 180s / 3 minutes)
        """
        logger.info(f"Waiting for {self.ip} to reboot...")

        # Wait for device to go down
        await asyncio.sleep(10)

        start_time = asyncio.get_event_loop().time()
        phase = "ping"  # ping -> web -> login_ready

        while asyncio.get_event_loop().time() - start_time < timeout:
            elapsed = int(asyncio.get_event_loop().time() - start_time)

            if phase == "ping":
                if await self._ping_device():
                    logger.info(f"{self.ip} responding to ping after {elapsed}s, waiting for web server...")
                    phase = "web"
                    await asyncio.sleep(5)
                    continue

            elif phase == "web":
                if await self._check_web_server():
                    logger.info(f"{self.ip} web server is up after {elapsed}s, checking login-ready...")
                    phase = "login_ready"
                    await asyncio.sleep(3)
                    continue

            elif phase == "login_ready":
                ready, status = await self._check_login_ready()
                if ready:
                    logger.info(f"{self.ip} is login-ready after {elapsed}s")
                    return True
                elif status == "upgrade_in_progress":
                    logger.info(f"{self.ip} upgrade in progress post-reboot ({elapsed}s elapsed)...")
                    await asyncio.sleep(15)
                    continue
                else:
                    logger.info(f"{self.ip} not login-ready yet ({status}), waiting...")

            await asyncio.sleep(5)

        logger.error(f"{self.ip} did not come back online within {timeout}s")
        return False

    async def _check_login_ready(self) -> tuple:
        """Probe the login endpoint to check if the device is ready to accept logins.

        Returns:
            Tuple of (ready: bool, status: str) where status describes what we saw.
        """
        import tempfile
        try:
            login_url = f"{self._base_url}/cgi-bin/luci"
            username = self.credentials.get("username", "admin")
            password = self.credentials.get("password", "admin")

            if not self._cookie_file:
                cookie_fd = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
                self._cookie_file = cookie_fd.name
                cookie_fd.close()

            login_form = (
                f"username={urllib.parse.quote(username, safe='')}"
                f"&password={urllib.parse.quote(password, safe='')}"
            )
            proc, stdout, stderr = await self._run_curl_with_stdin_config(
                [
                    "curl", "-s", "-k", "-m", "10",
                    "--interface", self.interface,
                    "-c", self._cookie_file, "-b", self._cookie_file,
                    "-X", "POST",
                    "-H", "Content-Type: application/x-www-form-urlencoded",
                ],
                login_url,
                form_data=login_form,
            )

            if proc.returncode != 0 or not stdout:
                return False, "no_response"

            response = stdout.decode("utf-8", errors="ignore").lower()

            if "sw_upgrade_is_in_progress" in response:
                return False, "upgrade_in_progress"

            if "auth_failed" in response:
                # After reboot, auth_failed could mean the device is still
                # initializing its auth subsystem. But it could also mean
                # credentials are wrong. We return True here because the
                # device IS responding to login attempts — connect() will
                # handle credential rotation properly.
                return True, "auth_responding"

            # Any other response (stok, password_change_required, lockout, etc.)
            # means the device is ready for a real login attempt
            return True, "ready"

        except Exception as e:
            logger.debug(f"Login-ready check failed: {e}")
            return False, f"error: {e}"

    async def _ping_device(self) -> bool:
        """Ping the device using interface binding if available."""
        try:
            cmd = ["ping", "-c", "1", "-W", "2"]
            if self.interface:
                cmd.extend(["-I", self.interface])
            cmd.append(self.ip)

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
            return proc.returncode == 0
        except Exception:
            return False

    async def _check_web_server(self) -> bool:
        """Check if the web server is responding, and re-pick the URL scheme.

        A firmware upgrade can change the scheme the device serves. ePMP-AX
        5.3.x serves HTTP only, so ``connect()`` falls back to ``http://``.
        After the upgrade to 5.11.x, HTTP answers every request, including
        the login POST, with an empty ``307`` redirect to HTTPS. A stale
        ``http://`` base URL makes ``_check_login_ready()`` read that empty
        body as ``no_response`` until the reboot wait times out. Probe HTTPS
        first, the same order as ``connect()``, and keep the scheme that
        answered.
        """
        for base_url in (f"https://{self.ip}", f"http://{self.ip}"):
            if await self._probe_http_status(f"{base_url}/"):
                if base_url != self._base_url:
                    logger.info(f"{self.ip} web server now answers on {base_url}")
                    self._base_url = base_url
                return True
        return False

    async def _probe_http_status(self, url: str) -> bool:
        """Return whether *url* gives any HTTP status (interface-bound curl)."""
        try:
            cmd = ["curl", "-s", "-k", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}"]
            if self.interface:
                cmd.extend(["--interface", self.interface])
            cmd.append(url)

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await proc.communicate()

            if proc.returncode == 0:
                status_code = stdout.decode().strip()
                # Any HTTP response means web server is up
                if status_code and status_code.isdigit():
                    return int(status_code) > 0
            return False
        except Exception:
            return False

    async def get_active_bank(self) -> int:
        """Get the currently active firmware bank."""
        try:
            status = await self.get_firmware_status()
            return status.get("activeBank", status.get("active_bank", 1))
        except Exception:
            return 1

    async def get_inactive_bank(self) -> int:
        """Get the inactive firmware bank number."""
        active = await self.get_active_bank()
        return 2 if active == 1 else 1

    async def set_device_name(self, name: str) -> bool:
        """Set device name."""
        return await self.apply_config({"system": {"deviceName": name}})

    async def set_management_ip(
        self,
        mode: str = "dhcp",
        ip: str = "",
        netmask: str = "",
        gateway: str = ""
    ) -> bool:
        """Set management IP configuration."""
        config = {
            "network": {
                "management": {
                    "ipMode": mode,
                    "ip": ip,
                    "netmask": netmask,
                    "gateway": gateway,
                }
            }
        }
        return await self.apply_config(config)

    async def set_password(self, new_password: str, username: str = None) -> bool:
        """Change the device password.

        Cambium ePMP devices support password change via the user management API
        or through configuration updates.

        Args:
            new_password: The new password to set.
            username: Username to change password for (defaults to 'admin').

        Returns:
            True if password changed successfully.
        """
        try:
            target_user = username or self.credentials.get("username", "admin")

            if not self._use_cgi:
                # Modern API - try user management endpoint
                try:
                    result = await self._api_post(
                        "/api/user/password",
                        {
                            "username": target_user,
                            "password": new_password,
                            "newPassword": new_password,
                        }
                    )
                    if result.get("status") == "ok" or result.get("success"):
                        logger.info(f"Password changed for {target_user} on {self.ip}")
                        return True
                except Exception:
                    pass

                # Try alternate API endpoint
                try:
                    result = await self._api_post(
                        "/api/system/password",
                        {
                            "username": target_user,
                            "oldPassword": self.credentials.get("password", ""),
                            "newPassword": new_password,
                        }
                    )
                    if result.get("status") == "ok" or result.get("success"):
                        logger.info(f"Password changed for {target_user} on {self.ip}")
                        return True
                except Exception:
                    pass

                # Try config-based approach
                try:
                    result = await self._api_post(
                        self.API_ENDPOINTS["config_set"],
                        {
                            "system": {
                                "users": [{
                                    "username": target_user,
                                    "password": new_password,
                                }]
                            }
                        }
                    )
                    if result.get("status") == "ok" or result.get("success"):
                        logger.info(f"Password changed via config for {target_user} on {self.ip}")
                        return True
                except Exception:
                    pass

            else:
                # CGI mode - use form-based password change
                try:
                    result = await self._cgi_post(
                        "/cgi-bin/password.cgi",
                        {
                            "username": target_user,
                            "old_password": self.credentials.get("password", ""),
                            "new_password": new_password,
                            "confirm_password": new_password,
                        }
                    )
                    if "success" in result.lower() or "changed" in result.lower():
                        logger.info(f"Password changed for {target_user} on {self.ip}")
                        return True
                except Exception:
                    pass

                # Try alternate CGI endpoint
                try:
                    result = await self._cgi_post(
                        "/cgi-bin/luci/admin/system/password",
                        {
                            "cbid.system._pass.pw1": new_password,
                            "cbid.system._pass.pw2": new_password,
                        }
                    )
                    if "success" in result.lower() or "200" in result:
                        logger.info(f"Password changed for {target_user} on {self.ip}")
                        return True
                except Exception:
                    pass

            logger.error(f"Failed to change password on {self.ip}")
            return False

        except Exception as e:
            logger.error(f"Failed to change password: {e}")
            return False

    async def apply_ap_naming(self, hostname: str, ssid: str) -> bool:
        """Apply AP naming via set_param.

        Sets wirelessInterfaceSSID, snmpSystemName, and systemConfigDeviceName
        directly through the set_param endpoint. No reboot required.

        Args:
            hostname: Hostname to set (e.g., "tw24-north")
            ssid: SSID to set (e.g., "tw24-north" for Cambium)

        Returns:
            True if config applied successfully
        """
        logger.info(f"Applying AP naming to {self.ip}: hostname={hostname}, ssid={ssid}")

        try:
            props = {
                "wirelessInterfaceSSID": ssid,
                "snmpSystemName": hostname,
                "systemConfigDeviceName": hostname,
            }
            return await self._apply_config_settings_curl(props)

        except Exception as e:
            logger.error(f"Failed to apply AP naming: {e}")
            return False

    async def verify_config(self, expected_values: Optional[Dict[str, Any]] = None) -> bool:
        """Verify that configuration was applied correctly.

        Cambium config apply via native template (set_param) does NOT trigger
        a reboot — the config is applied in-place. So we skip the wait-for-down
        phase entirely and read config directly using the existing session.

        Falls back to disconnect/reconnect if the existing session is stale.

        Args:
            expected_values: Optional dict of field names to expected values.

        Returns:
            True if config verification passed.
        """
        logger.info(f"[CONFIG VERIFY] Verifying Cambium config on {self.ip}")

        # Build expected_values from last applied config if not provided
        if not expected_values and self._last_applied_config:
            # Native Cambium imports contain operational device_props rather
            # than the three identity fields used by apply_ap_naming().
            # Compare the safe scalar properties that were actually applied;
            # do not silently downgrade a readable config to UNVERIFIED just
            # because it has no SSID/hostname/device-name fields.
            expected_values = self._verification_values(self._last_applied_config)
            if expected_values:
                logger.info(
                    f"[CONFIG VERIFY] Built {len(expected_values)} safe expected values "
                    "from last applied config"
                )

        # Try reading config with the existing session first (no reboot expected)
        if self._stok and self._cookie_file:
            logger.info(f"[CONFIG VERIFY] Trying existing session for config read")
            config = await self._get_config_curl()
            if isinstance(config, dict) and config:
                return self._check_config_values(config, expected_values)
            logger.warning(f"[CONFIG VERIFY] Existing session failed, will reconnect")

        # Fallback: disconnect and reconnect with credential rotation
        await self.disconnect()

        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            try:
                logger.info(f"[CONFIG VERIFY] Login attempt {attempt}/{max_attempts} for {self.ip}")
                if not await self.connect():
                    login_err = self.login_error or ""
                    auth_keywords = ["credentials", "password", "locked", "session", "unauthorized"]
                    if any(kw in login_err.lower() for kw in auth_keywords):
                        logger.error(f"[CONFIG VERIFY] Auth/lockout error, stopping retries: {login_err}")
                        return False
                    logger.warning(f"[CONFIG VERIFY] Reconnect attempt {attempt} failed: {login_err}")
                    if attempt < max_attempts:
                        await asyncio.sleep(10)
                    continue

                config = await self._get_config_curl()

                if not isinstance(config, dict) or not config:
                    logger.warning(f"[CONFIG VERIFY] Attempt {attempt}: failed to read config from {self.ip}")
                    await self.disconnect()
                    if attempt < max_attempts:
                        await asyncio.sleep(10)
                    continue

                return self._check_config_values(config, expected_values)

            except Exception as e:
                logger.warning(f"[CONFIG VERIFY] Attempt {attempt} error: {e}")
                await self.disconnect()
                if attempt < max_attempts:
                    await asyncio.sleep(10)

        logger.error(f"[CONFIG VERIFY] All {max_attempts} login attempts failed for {self.ip}")
        return False

    _VERIFY_FIELD_ALIASES = {
        "ssid": "wirelessInterfaceSSID",
        "hostname": "snmpSystemName",
        "devicename": "systemConfigDeviceName",
    }
    @staticmethod
    def _scalar_props(props: Dict[str, Any]) -> Dict[str, Any]:
        return {
            key: value
            for key, value in (props or {}).items()
            if not str(key).startswith("_") and isinstance(value, (str, int, float, bool))
        }

    @classmethod
    def _verification_values(cls, props: Dict[str, Any]) -> Dict[str, Any]:
        """Return the contract's read-back expectations for applied props.

        Fleet-policy, role, and mode-action fields are verified as exact
        values. Secrets and device defaults are never part of the set.
        """
        return ownership_expected_values(
            cls.FIELD_OWNERSHIP, cls._scalar_props(props), include_mode_action=True
        )

    def applied_config_expectations(self) -> Optional[Dict[str, Any]]:
        if not self._last_applied_config:
            return None
        return self._verification_values(self._last_applied_config) or None

    @staticmethod
    def _verification_value(value: Any) -> str:
        """Normalize Cambium scalar representations without logging values."""
        if isinstance(value, bool):
            return "1" if value else "0"
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        normalized = str(value).strip().lower()
        if normalized in ("true", "yes", "on", "enabled"):
            return "1"
        if normalized in ("false", "no", "off", "disabled"):
            return "0"
        return normalized

    @classmethod
    def _config_values_match(cls, expected: Any, actual: Any) -> bool:
        return cls._verification_value(expected) == cls._verification_value(actual)

    def _check_config_values(self, config: Dict[str, Any], expected_values: Optional[Dict[str, Any]] = None):
        """Check a read-back config dict against expected values.

        Returns ``True`` when every expected value matched, ``False`` on a
        mismatch, and :data:`UNVERIFIED` when there is nothing to compare — the
        config was readable but we confirmed no specific value, so we must not
        claim a green success.
        """
        if not expected_values:
            logger.info(f"[CONFIG VERIFY] Config readable but no expected values to confirm — UNVERIFIED")
            return UNVERIFIED

        missing = False
        checked = 0
        self.last_verify_mismatches = []
        for field, expected in expected_values.items():
            property_name = self._VERIFY_FIELD_ALIASES.get(field, field)
            if property_name not in config:
                missing = True
                logger.warning(
                    f"[CONFIG VERIFY] Read-back omitted expected property {property_name}"
                )
                continue
            checked += 1
            if not self._config_values_match(expected, config[property_name]):
                logger.error(f"[CONFIG VERIFY] Property mismatch: {property_name}")
                self.last_verify_mismatches.append(property_name)
        if self.last_verify_mismatches:
            return False

        if not checked or missing:
            logger.info(
                f"[CONFIG VERIFY] Read-back was incomplete ({checked}/{len(expected_values)} "
                "properties confirmed) — UNVERIFIED"
            )
            return UNVERIFIED

        logger.info(f"[CONFIG VERIFY] All expected values verified successfully")
        return True

    async def _get_config_curl(self) -> Dict[str, Any]:
        """Read device config using curl with interface binding.

        Uses the get_param endpoint which returns full config as JSON.
        Requires an active stok session from connect().

        The endpoint requires form body: act=config_regular&debug=true
        Response format: {"success":"1", "device_props": {...}, "template_props": {...}, ...}
        Returns the device_props dict (flat key/value config).
        """
        if not self._stok:
            logger.warning(f"[CONFIG VERIFY] No stok available for config read")
            return {}

        url = f"{self._base_url}/cgi-bin/luci/;stok={self._stok}/admin/get_param"
        cmd = [
            "curl", "-s", "-k", "-m", "10",
            "--interface", self.interface,
            "-b", self._cookie_file,
            "-X", "POST",
            "-H", "Content-Type: application/x-www-form-urlencoded",
        ]

        try:
            proc, stdout, stderr = await self._run_curl_with_stdin_config(
                cmd, url, form_data="act=config_regular&debug=true",
            )

            if proc.returncode == 0 and stdout:
                text = stdout.decode("utf-8", errors="ignore")
                stripped = text.strip()
                if stripped.startswith("<?xml") or stripped.startswith("<!DOCTYPE") or stripped.startswith("<html"):
                    logger.warning(f"[CONFIG VERIFY] get_param returned HTML/XML error page")
                    return {}
                try:
                    data = json.loads(text)
                    # Response wraps config in device_props
                    device_props = data.get("device_props", {})
                    if device_props:
                        logger.info(f"[CONFIG VERIFY] Config read OK, {len(device_props)} keys in device_props")
                        return device_props
                    # Fallback: maybe flat keys at top level
                    if data.get("success") == "1" or data.get("success") == 1:
                        logger.info(f"[CONFIG VERIFY] Config read OK, {len(data)} top-level keys")
                        return data
                    logger.warning(f"[CONFIG VERIFY] get_param response missing device_props: {list(data.keys())[:10]}")
                    return {}
                except json.JSONDecodeError:
                    logger.warning("[CONFIG VERIFY] get_param returned a non-JSON response")
                    return {}
            else:
                logger.warning(
                    "[CONFIG VERIFY] curl get_param failed: rc=%s, stderr_present=%s",
                    proc.returncode,
                    bool(stderr),
                )
                return {}
        except Exception as e:
            logger.error(f"[CONFIG VERIFY] _get_config_curl error: {e}")
            return {}
