"""Configuration management for Network Provisioner."""

import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any, ClassVar, Optional, Dict, List, Tuple

import yaml
from pydantic import BaseModel, Field, TypeAdapter, ValidationError, create_model, field_validator
from dotenv import load_dotenv

from .vendor_ips import device_ips_vendors, primary_ip
from .vendor_registry import credential_defaults, firmware_source_config_defaults

logger = logging.getLogger(__name__)

# Runtime-mutable device settings overrides (persisted across restarts).
# This file holds the subset of `device_settings.*` that the UI can edit at
# runtime (currently just `tarana.operator_id`). It is overlaid on top of
# `config.device_settings` after the YAML config is loaded, so UI edits
# survive a `systemctl restart provisioner-web`.
#
# Lives under /var/lib/provisioner (runtime state) rather than
# /etc/provisioner (install-time config) so we never round-trip user-edited
# YAML through PyYAML (which would drop comments/formatting). See PR #47.
DEVICE_SETTINGS_OVERRIDES_PATH = Path("/var/lib/provisioner/device-settings.json")


class ManagementNetworkConfig(BaseModel):
    """Management network configuration for switch-to-Pi communication."""
    enabled: bool = True  # Enable management IP on VLAN 1990
    ip: str = "192.168.88.10"  # Pi's management IP on VLAN 1990
    netmask: str = "255.255.255.0"
    switch_ip: Optional[str] = "192.168.88.1"  # Switch's IP on VLAN 1990 (for reference only)
    vlan: Optional[int] = 1990  # Management VLAN (tagged on trunk)
    # Bench switch login. Kept apart from the MikroTik device credential,
    # which is for the devices being provisioned. Defaults to the
    # PROVISIONER_SWITCH_USERNAME and PROVISIONER_SWITCH_PASSWORD env vars
    # (written by setup_switch.sh), so hosts whose config.yaml predates
    # these fields still pick them up. An empty username means "admin". An
    # empty password keeps the old fallback to credentials.mikrotik
    # (switch_management_credentials).
    switch_username: str = Field(
        default_factory=lambda: os.getenv("PROVISIONER_SWITCH_USERNAME", "") or "admin"
    )
    switch_password: str = Field(
        default_factory=lambda: os.getenv("PROVISIONER_SWITCH_PASSWORD", "")
    )

    @field_validator("switch_username", "switch_password", mode="before")
    @classmethod
    def expand_env_var(cls, v: str) -> str:
        """Expand environment variables in the switch login."""
        if v and v.startswith("${") and v.endswith("}"):
            return os.getenv(v[2:-1], "")
        return v

    @field_validator("switch_username")
    @classmethod
    def default_switch_username(cls, v: str) -> str:
        """Use the RouterOS default account when no username is set."""
        return v or "admin"


class NetworkConfig(BaseModel):
    """Network interface configuration."""
    interface: str = "eth0"
    mode: str = "vlan"  # "vlan" for multi-port, "simple" for single port DHCP
    scan_delay: int = Field(default=10, ge=1, le=60)
    device_boot_timeout: int = Field(default=90, ge=30, le=300)
    management: ManagementNetworkConfig = Field(default_factory=ManagementNetworkConfig)


# Known link-local IPs for device types (`ports.device_ips` in config.yaml).
# One typed `str` field per vendor, so a partial override in config.yaml
# keeps every other vendor's default (pydantic backfills omitted fields).
# Fields and defaults derive from the single vendor-IP registry
# (vendor_ips.py, Story 4 / #74) — a new registry vendor appears here
# automatically. Only the vendor's *primary* IP is overridable here;
# alternate addresses (e.g. Tachyon's 192.168.1.1) live in the registry
# only, matching the pre-registry schema. device_ips_vendors() keeps the
# historical field/serialization order.
DeviceIPsConfig = create_model(
    "DeviceIPsConfig",
    **{vendor: (str, primary_ip(vendor)) for vendor in device_ips_vendors()}
)
DeviceIPsConfig.__doc__ = (
    "Known link-local IPs for device types (derived from "
    "vendor_ips.VENDOR_LINK_LOCAL_IPS)."
)


class PortsConfig(BaseModel):
    """Port/VLAN configuration for multi-device provisioning."""
    vlan_start: int = Field(default=1991, ge=1, le=4094)
    num_ports: int = Field(default=6, ge=1, le=48)  # 6 ports for 8-port switch (7=WAN, 8=trunk)
    # Switch ports the provisioner leaves alone: no VLAN interface, no
    # detection, no provisioning, no reset. Use for a port that carries
    # something else, such as an out-of-band device.
    disabled: List[int] = Field(default_factory=list)
    local_ip: str = "169.254.1.2"
    device_ips: DeviceIPsConfig = Field(default_factory=DeviceIPsConfig)


class SimpleModeConfig(BaseModel):
    """Simple mode configuration (single port, no managed switch).

    Used by the no-switch ThinkPad deployment. The base interface is treated
    as port 1 in PortManager; vendor link-local IPs are probed via the same
    DeviceLinkLocalIP.ALL list as multi-port mode, AND `subnet` is ARP-swept
    so already-DHCP'd devices are also discovered.
    """
    subnet: str = "192.168.1.0/24"


class DataConfig(BaseModel):
    """Local data directory configuration for firmware and configs."""
    local_path: str = "/var/lib/provisioner/repo"


class SnapshotsConfig(BaseModel):
    """Device-config snapshot store (epic #112 R3, issue #116).

    ``path`` unset means "a ``snapshots`` sibling of ``data.local_path``"
    (default install: ``/var/lib/provisioner/snapshots``) — outside the
    data repo so snapshots (which carry secrets at rest) are never synced
    or committed. The directory is created 0700 (files 0600) on first
    write by the service user; no install step is required.

    Retention (design doc D5, conservative defaults): keep the newest
    ``max_per_unit`` snapshots per (vendor, serial|MAC) unit and the newest
    ``max_total`` overall; older ones are evicted on capture with a logged
    eviction. Manual delete via the API always works regardless.
    """
    path: Optional[str] = None
    max_per_unit: int = Field(default=5, ge=1)
    max_total: int = Field(default=200, ge=1)


class DeviceCredentials(BaseModel):
    """Credentials for a device type."""
    username: str = "admin"
    password: str = ""
    backup_password: str = ""  # Backup password to try if primary fails
    bootstrap_password: str = ""  # Fleet-wide bootstrap password (MikroTik ZTP)
    # Fleet-wide th-ext-join onboarding PSK (MikroTik ZTP). This is the
    # passphrase wireless extenders use to join a gateway's hidden onboarding
    # SSID, so it MUST be identical across the whole fleet (per base-flash.rsc
    # `$onboardingPass`). Defaults to bootstrap_password when unset, matching
    # the canonical bench tool's WIFI_ONBOARDING_PASS fallback.
    onboarding_password: str = ""
    # Secret-owned device fields (docs/PROVISIONING_NORTH_STAR.md). These are
    # written by the handler's secret path after config, never by a template.
    wpa_key: str = ""  # Wireless encryption key (WPA2 PSK)
    snmp_community: str = ""  # SNMP read-only community
    snmp_write_community: str = ""  # Separate SNMP read-write community
    installer_password: str = ""  # Cambium installer account; secret-owned

    @field_validator(
        "password", "backup_password", "bootstrap_password", "onboarding_password",
        "wpa_key", "snmp_community", "snmp_write_community", "installer_password",
        mode="before",
    )
    @classmethod
    def expand_env_var(cls, v: str) -> str:
        """Expand environment variables in password."""
        if v and v.startswith("${") and v.endswith("}"):
            env_var = v[2:-1]
            return os.getenv(env_var, "")
        return v


def _default_credentials() -> Dict[str, "DeviceCredentials"]:
    """Per-vendor factory-default credentials (Story 3 / #73).

    The config-level source for vendor credential defaults, keyed by
    device-type string (mirrors ``_default_firmware_sources``) —
    ``main.py``, the credentials UI, and the setup readiness checks all
    derive from it. Since Story 6 (#76) the credential *data* lives in
    each vendor's VendorSpec (``vendor_registry.py``
    ``default_credentials``); this factory wraps it in typed
    ``DeviceCredentials`` models (the registry cannot construct them
    without importing this module). ``credential_defaults()`` sorts by
    vendor, preserving the historical alphabetical declaration order.
    """
    return {
        vendor: DeviceCredentials(**kwargs)
        for vendor, kwargs in credential_defaults().items()
    }


class NotificationsConfig(BaseModel):
    """Notification service configuration."""
    slack_webhook: Optional[str] = None
    discord_webhook: Optional[str] = None

    @field_validator("slack_webhook", "discord_webhook", mode="before")
    @classmethod
    def expand_env_var(cls, v: Optional[str]) -> Optional[str]:
        """Expand environment variables."""
        if v and v.startswith("${") and v.endswith("}"):
            env_var = v[2:-1]
            return os.getenv(env_var)
        return v


class GPIOConfig(BaseModel):
    """GPIO pin configuration for LEDs and buzzer."""
    enabled: bool = True
    green_led: int = 7
    red_led: int = 8
    yellow_led: int = 9
    buzzer: int = 10


class DisplayConfig(BaseModel):
    """Display sleep/wake configuration."""
    sleep_timeout: int = Field(default=300, ge=0)  # 0 = disabled
    wake_on_connect: bool = True
    use_dpms: bool = True
    use_backlight: bool = True


class LabelPrinterConfig(BaseModel):
    """Client-side label printer integration."""
    enabled: bool = False
    provider: str = "brady_web_bluetooth"
    auto_print_mikrotik_netinstall: bool = True
    copies: int = Field(default=1, ge=1)


class LoggingConfig(BaseModel):
    """Logging configuration."""
    level: str = "INFO"
    file: str = "/var/log/provisioner.log"
    db: str = "/var/lib/provisioner/history.db"


class FirmwareSourceConfig(BaseModel):
    """Configuration for a single vendor firmware source."""
    enabled: bool = True
    check_interval: int = Field(default=86400, ge=300, le=604800)  # seconds (default 24h)
    auto_download: bool = False  # False = notify only, True = auto-download
    channel: str = "release"  # Vendor-specific channel (release/beta or long-term/stable/testing)
    include_beta: bool = False  # Deprecated: ignored
    models: list = Field(default_factory=list)  # Empty = all models

    @property
    def effective_channel(self) -> str:
        """Resolve the effective channel."""
        valid_channels = {"release", "beta", "long-term", "stable", "testing"}
        return self.channel if self.channel in valid_channels else "release"


# Historical _default_firmware_sources declaration order, preserved so
# config serialization and the firmware checker's source-init/check order
# stay byte-identical (#76). Cosmetic order metadata with the same
# partial-order semantics as vendor_ips.py's tuples: registry vendors
# missing from this tuple are appended in registration order, so adding a
# vendor still needs only its register(VendorSpec(...)) entry; a
# consistency test rejects stale (removed) vendors here.
_FIRMWARE_SOURCE_DEFAULTS_ORDER = ("tachyon", "mikrotik", "ubiquiti", "cambium")


def _default_firmware_sources():
    """Default firmware-checker source configs, one per vendor with an
    auto-fetch source class. Since Story 6 (#76) the per-vendor defaults
    live in each vendor's VendorSpec (``vendor_registry.py``
    ``firmware_source_defaults``); this factory wraps them in typed
    ``FirmwareSourceConfig`` models."""
    defaults = firmware_source_config_defaults()
    ordered = [v for v in _FIRMWARE_SOURCE_DEFAULTS_ORDER if v in defaults]
    ordered += [v for v in defaults if v not in _FIRMWARE_SOURCE_DEFAULTS_ORDER]
    return {vendor: FirmwareSourceConfig(**defaults[vendor]) for vendor in ordered}


class FirmwareCheckerConfig(BaseModel):
    """Automatic firmware checking configuration."""
    enabled: bool = True  # Enabled by default
    default_check_interval: int = Field(default=86400, ge=300)  # 24 hours
    default_auto_download: bool = False
    sources: Dict[str, FirmwareSourceConfig] = Field(default_factory=_default_firmware_sources)


class FirmwareConfig(BaseModel):
    """Firmware update configuration."""
    dual_bank_update: bool = True
    verify_after_reboot: bool = True
    reboot_wait_timeout: int = Field(default=180, ge=60, le=600)
    checker: FirmwareCheckerConfig = Field(default_factory=FirmwareCheckerConfig)


class FeaturesConfig(BaseModel):
    """Feature flags for untested or incomplete functionality.

    All flags default to False (disabled). Enable as features are tested.
    """
    mode_config: bool = False           # AP/PTP mode config endpoints
    config_backup: bool = False         # Config backup during provisioning
    device_overrides: bool = False      # MAC-based device override provisioning
    apply_config_ubiquiti: bool = False # Ubiquiti config application
    apply_config_tarana: bool = False   # Tarana config application (stub)
    netinstall_enabled: bool = True      # Manual and automatic MikroTik Netinstall


class ProvisioningConfig(BaseModel):
    """Cross-vendor provisioning job defaults.

    ``default_role`` selects the site-role config overlay
    (``configs/templates/{vendor}/roles/{role}/``) applied to jobs that do
    not choose a role explicitly. Roles are opaque strings derived from the
    template tree — there is no role enum. None (the default) resolves
    configs exactly as before role overlays existed.
    """
    default_role: Optional[str] = None
    auto_provision: bool = True
    transient_credentials_only: bool = False


class TransientCredentialsConfigError(ValueError):
    """A transient-only profile contains a persistent device credential."""


class TaranaDeviceConfig(BaseModel):
    """Tarana-specific provisioning settings."""
    operator_id: Optional[int] = None


class MikrotikDeviceConfig(BaseModel):
    """MikroTik-specific provisioning settings."""
    DEFAULT_ZTP_API_URL: ClassVar[str] = "https://wifi.infra.treehouse.mn"

    ztp_api_url: Optional[str] = DEFAULT_ZTP_API_URL  # ZTP API base URL (wifi-api ZTP service)
    ztp_api_key: Optional[str] = None  # API key for the ZTP GETs (credentials, bootstrap) + register
    # Ops per-device render-credential contract (business-router localadmin
    # login). Both must be set to enable transient credential acceptance;
    # otherwise the feature stays dormant. The token is a short-lived bearer
    # bound to an operator-approved bench job — keep it out of argv/logs.
    render_credentials_url: Optional[str] = None
    render_credentials_token: Optional[str] = None

    @field_validator("ztp_api_url", mode="before")
    @classmethod
    def default_ztp_api_url(cls, v: Optional[str]) -> str:
        """Fall back to the prod URL for blank/None values.

        Preset configs ship `ztp_api_url:` (loads as None), which would
        otherwise override the field default and break registration with
        'ztp_api_url not configured'. Normalize empty → default here.
        """
        if v is None or (isinstance(v, str) and not v.strip()):
            return cls.DEFAULT_ZTP_API_URL
        return v

    @field_validator("ztp_api_key", "render_credentials_token", mode="before")
    @classmethod
    def expand_env_var(cls, v: Optional[str]) -> Optional[str]:
        if v and v.startswith("${") and v.endswith("}"):
            env_var = v[2:-1]
            return os.environ.get(env_var, "")
        return v


class DeviceSettingsConfig(BaseModel):
    """Per-device-type provisioning settings."""
    tarana: TaranaDeviceConfig = Field(default_factory=TaranaDeviceConfig)
    mikrotik: MikrotikDeviceConfig = Field(default_factory=MikrotikDeviceConfig)


class EquipmentRegistryConfig(BaseModel):
    """Equipment registry — POST device metadata after successful provisioning."""
    url: Optional[str] = None
    api_key: Optional[str] = None

    @field_validator("api_key", mode="before")
    @classmethod
    def expand_env_var(cls, v: Optional[str]) -> Optional[str]:
        if v and v.startswith("${") and v.endswith("}"):
            env_var = v[2:-1]
            return os.getenv(env_var)
        return v


class AnalyticsConfig(BaseModel):
    """Analytics/telemetry configuration for central event reporting."""
    enabled: bool = False
    url: Optional[str] = None
    site_id: str = "default"
    api_key: Optional[str] = None

    @field_validator("api_key", mode="before")
    @classmethod
    def expand_env_var(cls, v: Optional[str]) -> Optional[str]:
        """Expand environment variables."""
        if v and v.startswith("${") and v.endswith("}"):
            env_var = v[2:-1]
            return os.getenv(env_var)
        return v


class WebSecurityConfig(BaseModel):
    """Web UI and API security controls."""
    api_token: str = Field(
        default_factory=lambda: os.getenv("PROVISIONER_API_TOKEN", "")
    )
    webhook_token: str = Field(
        default_factory=lambda: os.getenv("PROVISIONER_SWITCH_WEBHOOK_TOKEN", "")
    )
    allow_loopback_without_token: bool = True

    @field_validator("api_token", "webhook_token", mode="before")
    @classmethod
    def expand_env_var(cls, v: Any) -> str:
        """Expand environment variables in web tokens."""
        if v is None:
            return ""
        if isinstance(v, str) and v.startswith("${") and v.endswith("}"):
            return os.getenv(v[2:-1], "")
        return str(v)


class Config(BaseModel):
    """Main configuration class."""
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    ports: PortsConfig = Field(default_factory=PortsConfig)
    simple_mode: SimpleModeConfig = Field(default_factory=SimpleModeConfig)
    data: DataConfig = Field(default_factory=DataConfig)
    credentials: Dict[str, DeviceCredentials] = Field(default_factory=_default_credentials)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    gpio: GPIOConfig = Field(default_factory=GPIOConfig)
    display: DisplayConfig = Field(default_factory=DisplayConfig)
    label_printer: LabelPrinterConfig = Field(default_factory=LabelPrinterConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    snapshots: SnapshotsConfig = Field(default_factory=SnapshotsConfig)
    firmware: FirmwareConfig = Field(default_factory=FirmwareConfig)
    features: FeaturesConfig = Field(default_factory=FeaturesConfig)
    provisioning: ProvisioningConfig = Field(default_factory=ProvisioningConfig)
    device_settings: DeviceSettingsConfig = Field(default_factory=DeviceSettingsConfig)
    equipment_registry: EquipmentRegistryConfig = Field(default_factory=EquipmentRegistryConfig)
    analytics: AnalyticsConfig = Field(default_factory=AnalyticsConfig)
    web: WebSecurityConfig = Field(default_factory=WebSecurityConfig)

    @field_validator("credentials", mode="before")
    @classmethod
    def _backfill_credential_defaults(cls, v: Any) -> Any:
        """Deep-merge a YAML ``credentials:`` mapping over the factory defaults.

        With a plain ``Dict`` field, a partial ``credentials:`` block in a
        host ``config.yaml`` would *replace* the whole dict — a file setting
        only ``mikrotik`` would silently drop the cambium/tachyon/ubiquiti
        factory logins, and ``tachyon: {password: x}`` would lose the
        ``root`` username. So: defaults first, YAML wins per field. Unknown
        vendor keys pass through unchanged (harmless), and a bare
        ``vendor:`` key (parsed as None) keeps that vendor's defaults.
        A malformed non-mapping value (e.g. a YAML list) passes through
        untouched so pydantic raises ValidationError, exactly as the
        pre-Story-3 typed model did.
        """
        if v is not None and not isinstance(v, dict):
            return v
        merged: Dict[str, Any] = {
            vendor: creds.model_dump()
            for vendor, creds in _default_credentials().items()
        }
        if isinstance(v, dict):
            for vendor, block in v.items():
                if isinstance(block, dict):
                    vendor_creds = dict(merged.get(vendor, {}))
                    vendor_creds.update(block)
                    merged[vendor] = vendor_creds
                elif block is not None:
                    # Already-built DeviceCredentials (programmatic use) or
                    # invalid input — hand it to pydantic validation as-is.
                    merged[vendor] = block
        return merged


def expand_env_vars(obj):
    """Recursively expand environment variables in a dict."""
    if isinstance(obj, dict):
        return {k: expand_env_vars(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [expand_env_vars(item) for item in obj]
    elif isinstance(obj, str):
        pattern = re.compile(r'\$\{([^}]+)\}')
        def replacer(match):
            return os.getenv(match.group(1), match.group(0))
        return pattern.sub(replacer, obj)
    return obj


def _device_settings_overrides_path(path: Optional[Path] = None) -> Path:
    """Resolve the overrides file path, honoring runtime patches.

    Looks up ``DEVICE_SETTINGS_OVERRIDES_PATH`` from the module each call so
    tests can monkeypatch the constant without re-binding all default args.
    """
    if path is not None:
        return path
    import provisioner.config as _module
    return _module.DEVICE_SETTINGS_OVERRIDES_PATH


def load_device_settings_overrides(
    path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read the device-settings overrides JSON file.

    Returns an empty dict if the file is missing, unreadable, or malformed —
    the YAML config defaults will be used in that case.
    """
    resolved = _device_settings_overrides_path(path)
    try:
        if not resolved.exists():
            return {}
        with open(resolved, "r") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            logger.warning("device-settings overrides at %s is not a JSON object; ignoring", resolved)
            return {}
        return data
    except (OSError, json.JSONDecodeError) as e:
        logger.warning("Failed to read device-settings overrides at %s: %s", resolved, e)
        return {}


def save_device_settings_overrides_dict(
    payload: Dict[str, Any],
    path: Optional[Path] = None,
) -> None:
    """Atomically write a dict to the device-settings overrides file.

    Use this when persisting only the fields the user actually edited
    (avoids snapshotting installer-time secrets that happen to live in the
    same in-memory subtree). Writes via temp file + rename so a crash
    cannot corrupt the file. The file is created with mode 0600.
    """
    resolved = _device_settings_overrides_path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(
        prefix=".device-settings.",
        suffix=".json.tmp",
        dir=str(resolved.parent),
    )
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, resolved)
    except Exception:
        # Best-effort cleanup of the temp file on failure.
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def save_device_settings_overrides(
    settings: "DeviceSettingsConfig",
    path: Optional[Path] = None,
) -> None:
    """Atomically persist the full DeviceSettingsConfig to disk.

    Prefer ``save_device_settings_overrides_dict`` when only some fields
    have been edited — this helper snapshots the entire subtree and will
    shadow any value also set in ``config.yaml``.
    """
    save_device_settings_overrides_dict(settings.model_dump(mode="json"), path)


def apply_device_settings_overrides(
    config: "Config",
    path: Optional[Path] = None,
) -> None:
    """Overlay persisted device-settings overrides onto the in-memory config.

    Only fields present in the JSON file are applied; missing fields keep
    whatever value came from `config.yaml` (or the model default).
    """
    overrides = load_device_settings_overrides(path)
    if not overrides:
        return

    # Merge by re-validating the device_settings subtree. This keeps the
    # overlay schema-aware (unknown fields will be rejected by pydantic).
    current = config.device_settings.model_dump(mode="json")
    merged = _deep_merge_dict(current, overrides)
    try:
        config.device_settings = DeviceSettingsConfig.model_validate(merged)
    except Exception as e:
        logger.warning("Ignoring device-settings overrides — failed to apply: %s", e)


def _deep_merge_dict(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge overlay into base (overlay wins for scalar values)."""
    result = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge_dict(result[key], value)
        else:
            result[key] = value
    return result


def switch_management_credentials(config: Any) -> Tuple[str, str]:
    """(username, password) for the bench management switch.

    Prefers the dedicated ``network.management.switch_password`` secret.
    When it is unset, falls back to the historical source: the MikroTik
    device credential.

    The switch is *infrastructure* — present regardless of which device
    vendors are enabled — so this must not assume a ``mikrotik`` entry
    exists in the credentials table: a ``PROVISIONER_VENDORS`` allowlist
    without mikrotik filters that entry out of the derived defaults.
    Falls back to the MikroTik factory default (admin, empty password),
    which is exactly what the table's backfilled default holds in a full
    build.
    """
    mgmt = getattr(getattr(config, "network", None), "management", None)
    if getattr(mgmt, "switch_password", ""):
        return mgmt.switch_username, mgmt.switch_password
    # config.credentials is a plain dict (Story 3 / #73) — .get(), not getattr.
    credentials_table = getattr(config, "credentials", None)
    if not isinstance(credentials_table, dict):
        credentials_table = {}
    creds = credentials_table.get("mikrotik")
    if creds is None:
        return "admin", ""
    return creds.username, creds.password


def _transient_credentials_only_enabled(raw_config: Any) -> bool:
    if not isinstance(raw_config, dict):
        return False
    provisioning = raw_config.get("provisioning")
    if not isinstance(provisioning, dict):
        return False
    try:
        return TypeAdapter(bool).validate_python(
            provisioning.get("transient_credentials_only", False)
        )
    except ValidationError:
        return False


def load_config(config_path: str = "config.yaml", env_file: str = ".env") -> Config:
    """Load configuration from YAML file and environment variables.

    Args:
        config_path: Path to the YAML configuration file.
        env_file: Path to the .env file for environment variables.

    Returns:
        Config object with all settings.
    """
    # Load environment variables from .env file
    env_path = Path(env_file)
    if env_path.exists():
        load_dotenv(env_path)

    # Load YAML configuration
    config_file = Path(config_path)
    if not config_file.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_file, "r") as f:
        raw_config = yaml.safe_load(f)

    # Expand environment variables
    expanded_config = expand_env_vars(raw_config)

    try:
        config = Config(**expanded_config)
    except ValidationError:
        if _transient_credentials_only_enabled(expanded_config):
            raise TransientCredentialsConfigError(
                "transient_credentials_only config validation failed"
            ) from None
        raise

    # Overlay runtime device-settings overrides (UI-editable, persisted).
    apply_device_settings_overrides(config)

    if config.provisioning.transient_credentials_only:
        validate_transient_credentials(config)

    return config


def validate_transient_credentials(config: Config) -> None:
    """Reject persistent device credentials in the transient-only profile."""
    defaults = _default_credentials()
    for device_type, credentials in config.credentials.items():
        default = defaults.get(device_type)
        if default is None or credentials != default:
            raise TransientCredentialsConfigError(
                "transient_credentials_only rejects non-default credentials"
            )

    management = getattr(config.network, "management", None)
    if getattr(management, "switch_password", ""):
        raise TransientCredentialsConfigError(
            "transient_credentials_only rejects a switch password"
        )

    credentials_path = Path(config.data.local_path) / "credentials.json"
    if credentials_path.exists():
        raise TransientCredentialsConfigError(
            "transient_credentials_only rejects an existing credentials.json file"
        )


# Global config instance (set by main.py)
_config: Optional[Config] = None


def get_config() -> Config:
    """Get the global configuration instance."""
    if _config is None:
        raise RuntimeError("Configuration not loaded. Call load_config() first.")
    return _config


def set_config(config: Config) -> None:
    """Set the global configuration instance."""
    global _config
    _config = config
