"""Port and VLAN management for multi-device provisioning.

Architecture:
- Each switch port is assigned a unique VLAN (e.g., port 1 = VLAN 101)
- OrangePi connects via trunk port with access to all VLANs
- VLAN subinterfaces created on OrangePi (e.g., eth0.101, eth0.102)
- Each VLAN interface gets a link-local IP (169.254.1.x) for device access
- Devices respond on their default link-local addresses:
  - Cambium ePMP: 169.254.1.1
  - Tachyon: 169.254.1.1
  - Tarana: 169.254.100.1
  - Ubiquiti AirMax/Wave: 192.168.1.20
  - Mikrotik: Various (often 192.168.88.1 or DHCP)
"""

import asyncio
import json
import collections
import logging
import subprocess
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Callable, Awaitable, Tuple, Union

from .fingerprint import is_mikrotik_oui
from .vendor_ips import boot_ping_ips, probe_ip_candidates, registered_vendor_ips

#: PortState.result_reason when the device refused every login.
RESULT_LOGIN_FAILED = "login_failed"

logger = logging.getLogger(__name__)


@dataclass
class ProvisioningChecklist:
    """Tracks the status of each provisioning step.

    Each step can be:
    - None: Not started/not applicable
    - True: Success
    - False: Failed
    - "loading": In progress
    - "skipped": Intentionally skipped by user
    - "unverified": (config_verify only) config was sent but device state could
      not be confirmed (e.g. device changed management network, or the handler
      has no in-band read-back). Rendered amber — never a green success.
    """
    login: Optional[Union[bool, str]] = None
    model_confirmed: Optional[str] = None  # Stores model name on success, None if not done
    config_upload: Optional[Union[bool, str]] = None
    config_verify: Optional[Union[bool, str]] = None
    firmware_banks_initial: Optional[str] = None  # First observed firmware banks this run
    firmware_banks: Optional[str] = None  # "bank1:5.10.4|bank2:5.10.4|active:1" - both bank versions
    firmware_update_1: Optional[Union[bool, str]] = None  # First firmware update: None/loading/True/False
    firmware_update_2: Optional[Union[bool, str]] = None  # Second firmware update: None/loading/True/False
    reboot: Optional[Union[bool, str]] = None
    verify: Optional[Union[bool, str]] = None

    # Evolution Digital passive-qualification fields.  Populated only for ED
    # refurb router qualification runs (no firmware/config flow).
    link_qualification: Optional[Union[bool, str]] = None  # "loading" | "PASS" | "FAIL"
    flap_count: Optional[str] = None  # String count rendered in UI
    partner_port_connected: Optional[bool] = None  # Drives the red caution banner
    result_reason: Optional[str] = None  # Human-readable verdict summary
    vendor_oui: Optional[str] = None  # Upper-case "XX:XX:XX" prefix

    # Device identifiers discovered during provisioning
    mac_address: Optional[str] = None
    serial_number: Optional[str] = None

    # Track which device this checklist belongs to (to detect device changes)
    _device_fingerprint: Optional[str] = None

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "login": self.login,
            "model_confirmed": self.model_confirmed,
            "config_upload": self.config_upload,
            "config_verify": self.config_verify,
            "firmware_banks_initial": self.firmware_banks_initial,
            "firmware_banks": self.firmware_banks,
            "firmware_update_1": self.firmware_update_1,
            "firmware_update_2": self.firmware_update_2,
            "reboot": self.reboot,
            "verify": self.verify,
            "link_qualification": self.link_qualification,
            "flap_count": self.flap_count,
            "partner_port_connected": self.partner_port_connected,
            "result_reason": self.result_reason,
            "vendor_oui": self.vendor_oui,
            "mac_address": self.mac_address,
            "serial_number": self.serial_number,
        }

    def reset(self):
        """Reset all steps to None (for new provisioning attempt or device change)."""
        self.login = None
        self.model_confirmed = None
        self.config_upload = None
        self.config_verify = None
        self.firmware_banks_initial = None
        self.firmware_banks = None
        self.firmware_update_1 = None
        self.firmware_update_2 = None
        self.reboot = None
        self.verify = None
        self.link_qualification = None
        self.flap_count = None
        self.partner_port_connected = None
        self.result_reason = None
        self.vendor_oui = None
        self.mac_address = None
        self.serial_number = None
        self._device_fingerprint = None


class DeviceLinkLocalIP:
    """Known link-local/default IPs for device types.

    Derived from the vendor-IP views in ``provisioner.vendor_ips``
    (Stories 4/#74 and 6/#76). Add or change vendor IPs in the vendor's
    ``VendorSpec`` (``vendor_registry.py``), not here.

    Per-vendor address attributes (``CAMBIUM``, ``TACHYON``,
    ``TACHYON_ALT``, ``TARANA``, ``MIKROTIK``, ``UBIQUITI``, ...) are
    generated below from ``registered_vendor_ips()`` — the *unfiltered*
    registry — so they stay defined under a ``PROVISIONER_VENDORS``
    allowlist (they are facts about vendor gear, not detection
    candidates) and disappear automatically when a vendor's spec is
    removed. ``ALL`` / ``BOOT_PING`` derive from the *filtered* views:
    an allowlisted build only probes for enabled vendors.
    """

    # All (ip, [candidate vendors]) pairs to probe when detecting device
    # type — derived; registry order is the probe order.
    ALL = probe_ip_candidates()

    # IPs pinged during the boot wait for a quick liveness check — derived;
    # preserves the historical boot-ping order (MikroTik before Tarana).
    BOOT_PING = boot_ping_ips()

    # Some MikroTik units may be reset with different default LAN subnets.
    # We only probe these if standard defaults do not match. Deliberately
    # not part of the vendor-IP registry: fallbacks are conditional
    # behavior (probed only after every standard probe misses), not part
    # of the standard probe/boot-ping enumeration.
    MIKROTIK_FALLBACKS = [
        "192.168.0.1",
        "10.0.0.1",
    ]


def _generate_vendor_address_constants():
    """Attach <VENDOR> / <VENDOR>_ALT[n] address attributes to
    DeviceLinkLocalIP: <VENDOR> is the primary IP (e.g. CAMBIUM =
    "169.254.1.1"), <VENDOR>_ALT the second (e.g. TACHYON_ALT =
    "192.168.1.1"), <VENDOR>_ALT2... any further alternates."""
    for vendor, ips in registered_vendor_ips().items():
        setattr(DeviceLinkLocalIP, vendor.upper(), ips[0])
        for alt_index, alt_ip in enumerate(ips[1:], start=1):
            suffix = "_ALT" if alt_index == 1 else "_ALT{}".format(alt_index)
            setattr(DeviceLinkLocalIP, vendor.upper() + suffix, alt_ip)


_generate_vendor_address_constants()


@dataclass
class PortConfig:
    """Configuration for a single switch port."""
    port_number: int
    vlan_id: int
    interface_name: str  # e.g., "eth0.101"
    local_ip: str  # OrangePi's IP on this VLAN (e.g., "169.254.1.2")
    netmask: str = "255.255.255.0"
    secondary_ips: Optional[List[str]] = None  # Additional IPs for other device types (e.g., Tarana at 169.254.100.x)
    enabled: bool = True


@dataclass
class PortEvent:
    """One persisted timeline entry for a port. Never carries a secret value."""
    seq: int
    ts: float
    kind: str
    label: str
    key: Optional[str] = None
    status: Optional[Union[bool, str]] = None
    detail: Optional[str] = None
    run_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "kind": self.kind,
            "key": self.key,
            "label": self.label,
            "status": self.status,
            "detail": self.detail,
            "run_id": self.run_id,
        }


@dataclass
class PortState:
    """Current state of a port."""
    port_number: int
    vlan_id: int
    link_up: bool = False
    device_detected: bool = False
    device_type: Optional[str] = None
    device_ip: Optional[str] = None
    device_mac: Optional[str] = None  # MAC address (retrieved during provisioning)
    device_serial: Optional[str] = None  # Serial number (retrieved during provisioning)
    device_model: Optional[str] = None  # Device model (retrieved during fingerprint/provisioning)
    firmware_version: Optional[str] = None  # Firmware version (retrieved during fingerprint/provisioning)
    provisioning: bool = False
    last_seen: Optional[float] = None
    provisioning_ended: Optional[float] = None  # When provisioning finished (for grace period)
    ping_failures: int = 0  # Consecutive ping failures
    link_speed: Optional[str] = None  # Negotiated link speed (e.g., "1Gbps", "100Mbps")
    waiting_for_boot: bool = False  # True while waiting for device to boot
    boot_wait_until: Optional[float] = None  # Timestamp when boot wait ends
    boot_ping_responded: bool = False  # True once device responds to ping during boot
    last_result: Optional[str] = None  # "success" or "failed"
    last_error: Optional[str] = None  # Error message if failed
    needs_credentials: bool = False  # Last failure needs an operator login
    # Typed reason for the last failed run (RESULT_LOGIN_FAILED or None).
    # It stays through the reset reboot (link loss or ping loss), so the
    # card keeps the reset instruction. The next run start clears it.
    result_reason: Optional[str] = None
    reset_instruction: Optional[str] = None  # Resolved reset action line
    checklist: ProvisioningChecklist = field(default_factory=ProvisioningChecklist)  # Step-by-step progress
    # Ordered, run-specific validation plan plus generic status/detail maps.
    # The legacy checklist remains the compatibility surface for existing API
    # clients, while these fields let capability-driven flows (and MikroTik
    # Netinstall) expose only the checks they actually run.
    step_plan: List[Dict[str, str]] = field(default_factory=list)
    step_status: Dict[str, Union[bool, str]] = field(default_factory=dict)
    step_details: Dict[str, str] = field(default_factory=dict)
    provision_attempted: bool = False  # True once provisioning has been attempted (prevents re-trigger)
    last_provisioned_at: Optional[float] = None  # Timestamp of last successful provisioning (survives disconnect)
    last_provisioned_mac: Optional[str] = None  # MAC of the last successfully provisioned device — cooldown is bypassed when a different MAC appears
    last_bootp_fired_at: Optional[float] = None  # Timestamp of last BOOTP-triggered Netinstall fire — gates short retry cooldown regardless of outcome
    last_bootp_fired_mac: Optional[str] = None  # MAC from the last BOOTP-triggered Netinstall fire
    netinstall_class: Optional[str] = None
    netinstall_version: Optional[str] = None
    netinstall_expires_at: Optional[float] = None
    clean_netinstall_blocked: bool = False
    expecting_reboot: bool = False  # True during planned reboots (firmware updates)
    provisioning_task: Optional[asyncio.Task] = None  # Reference to active provisioning task for cancellation
    link_down_grace_task: Optional[asyncio.Task] = None  # Delayed cancel task for link flaps during provisioning

    # Post-provisioning mode (None = SM default, "ap", "ptp-a", "ptp-b")
    device_mode: Optional[str] = None
    mode_config: Optional[Dict[str, Any]] = None  # Naming params used to configure mode
    ptp_link_id: Optional[str] = None  # Canonical PTP link ID, e.g. "tw05-tw12"
    # The job-intent flow can require AP/PTP selection after base provisioning.
    # Until that flow sets this, mode actions remain optional.
    mode_selection_required: bool = False

    # Rolling buffer of (timestamp, link_up: bool, speed: Optional[str]) events
    # recorded on every switch-port webhook. Used by the passive Evolution
    # Digital handler to analyse flap patterns during refurb-qualification.
    link_events: Deque[Tuple[float, bool, Optional[str]]] = field(
        default_factory=lambda: collections.deque(maxlen=50)
    )

    # Server-owned timeline (survives kiosk reload and Chromium respawn).
    events: Deque["PortEvent"] = field(default_factory=lambda: collections.deque(maxlen=200))
    event_seq: int = 0
    run_id: Optional[str] = None  # Current provisioning run id
    boot_wait_started: Optional[float] = None  # When the current boot wait began
    # Active post-provision mode change: {id, mode, started, steps, status}
    mode_job: Optional[Dict[str, Any]] = None
    business_switch_job: Optional[Dict[str, Any]] = None
    # Seconds until auto-provisioning may run again for the same unit.
    reprovision_wait: int = 0


@dataclass
class ManagementConfig:
    """Management network configuration for switch-to-Pi communication."""
    enabled: bool = True
    ip: str = "192.168.88.10"  # Pi's management IP on VLAN 1990
    netmask: str = "255.255.255.0"
    switch_ip: Optional[str] = "192.168.88.1"  # Switch's IP on VLAN 1990 (for reference only)
    vlan: Optional[int] = 1990  # Management VLAN (tagged on trunk)
    # Credentials used by the reconcile loop to query the switch directly.
    # Optional — reconcile is disabled if either is missing.
    switch_username: Optional[str] = None
    switch_password: Optional[str] = None


class PortManager:
    """Manages switch ports, VLANs, and device detection.

    Typical setup with 8-port managed switch:
    - Ports 1-6: Access ports, each in unique VLAN (1991-1996)
    - Port 7: WAN/Internet uplink
    - Port 8: Trunk port to OrangePi with all VLANs

    OrangePi creates VLAN interfaces:
    - eth0.1990 -> 192.168.88.10/24 (management, for switch webhooks)
    - eth0.1991 -> 169.254.1.2/24 (for ether1)
    - eth0.1992 -> 169.254.1.2/24 (for ether2)
    - ...etc

    Switch has IP 192.168.88.1 on VLAN 1990 and sends port status
    webhooks to Pi at 192.168.88.10:8080/api/switch/port-event
    """

    def __init__(
        self,
        base_interface: str = "eth0",
        vlan_start: int = 1991,
        num_ports: int = 6,
        local_ip_base: str = "169.254.1.2",
        management: Optional[ManagementConfig] = None,
        setup_vlans: bool = True,
        mode_config_enabled: bool = False,
        events_path: Optional[str] = None,
        disabled_ports: Optional[List[int]] = None,
    ):
        """Initialize port manager.

        Args:
            base_interface: Base ethernet interface (e.g., "eth0")
            vlan_start: Starting VLAN ID for ports
            num_ports: Number of provisioning ports
            local_ip_base: Local IP address for OrangePi on each VLAN
            management: Management network configuration for switch communication
            setup_vlans: When True (default), create per-port VLAN subinterfaces
                and a management VLAN — the multi-port-with-switch deployment.
                When False, treat the base interface as the single provisioning
                port (no VLANs, no management subinterface) — the no-switch
                single-port deployment. num_ports is forced to 1 in this mode.
            disabled_ports: Port numbers to skip entirely in VLAN mode. A
                disabled port gets no VLAN interface and no port state, so
                switch events and detection ignore it.
        """
        self.base_interface = base_interface
        self.vlan_start = vlan_start
        self.setup_vlans = setup_vlans
        # Single-port mode collapses to one port on the base interface.
        self.num_ports = num_ports if setup_vlans else 1
        self.disabled_ports = set(disabled_ports or ()) if setup_vlans else set()
        self.local_ip_base = local_ip_base
        self.management = management or ManagementConfig()
        self.mode_config_enabled = mode_config_enabled
        # Single-port mode only: optional DHCP/static subnet to ARP-sweep for
        # devices that arrive at addresses outside the vendor link-local list
        # (e.g. routers that already DHCP'd to 192.168.1.x).  Set by
        # init_port_manager from config.simple_mode.subnet.
        self._simple_subnet: Optional[str] = None

        # Port configurations
        self.ports: Dict[int, PortConfig] = {}
        self.port_states: Dict[int, PortState] = {}

        # Callbacks. device_ip may be None for vendors detected passively
        # (e.g., Evolution Digital), which have no reachable management IP.
        self._on_device_detected: List[Callable[[int, str, Optional[str]], Awaitable[None]]] = []

        # Callback fired when a MikroTik device transmits a BOOTP request on a
        # port VLAN (i.e. is sitting in Netinstall listening mode). Receives
        # (port_number, client_mac). Used to auto-trigger Netinstall without
        # the tech having to click the UI button.
        self._on_device_in_bootp: List[Callable[[int, str], Awaitable[None]]] = []
        self._netinstall_selection_lock = threading.Lock()
        self._bootp_listener_tasks: Dict[int, asyncio.Task] = {}

        self._running = False
        self._initialized = False
        self._ptp_reservations: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self._ptp_reservation_lock = threading.RLock()
        # Per-port event log persistence (JSONL, one file per port).
        self.events_path = Path(events_path) if events_path else None
        self._events_loaded = False

    def _generate_port_configs(self) -> None:
        """Generate port configurations."""
        if not self.setup_vlans:
            # Single-port mode: one PortState on the base interface, no VLAN.
            port_config = PortConfig(
                port_number=1,
                vlan_id=0,  # unused without VLAN setup
                interface_name=self.base_interface,
                local_ip=self.local_ip_base,
                secondary_ips=[
                    "169.254.100.2/24",  # Tarana at 169.254.100.1
                    "192.168.1.2/24",    # Ubiquiti/Tachyon at 192.168.1.x
                    "192.168.88.11/32",  # MikroTik source IP
                ],
            )
            self.ports[1] = port_config
            self.port_states[1] = PortState(port_number=1, vlan_id=0)
            logger.info(
                f"Single-port mode: port 1 on {self.base_interface}, "
                f"secondary IPs {port_config.secondary_ips}"
            )
            return

        for i in range(self.num_ports):
            port_num = i + 1
            if port_num in self.disabled_ports:
                logger.info(f"Port {port_num} is disabled in config; skipping")
                continue
            vlan_id = self.vlan_start + i
            interface_name = f"{self.base_interface}.{vlan_id}"

            port_config = PortConfig(
                port_number=port_num,
                vlan_id=vlan_id,
                interface_name=interface_name,
                local_ip=self.local_ip_base,
                secondary_ips=[
                    "169.254.100.2/24",  # Tarana at 169.254.100.1
                    "192.168.1.2/24",    # Ubiquiti/Tachyon at 192.168.1.x
                    "192.168.88.11/32",  # Shared MikroTik source IP per provisioning VLAN
                ],
            )
            self.ports[port_num] = port_config
            logger.debug(f"Port {port_num} config: {interface_name}, IPs: {self.local_ip_base}, secondary: {port_config.secondary_ips}")

            self.port_states[port_num] = PortState(
                port_number=port_num,
                vlan_id=vlan_id,
            )

    async def setup(self) -> bool:
        """Setup management and VLAN interfaces (or base-interface aliases)."""
        self._generate_port_configs()

        if not self.setup_vlans:
            # Single-port mode: skip management VLAN and per-port VLAN creation.
            # Assign secondary IPs directly to the base interface so vendor
            # link-local subnets are reachable for ARP/HTTPS/SSH probes.
            try:
                await self._configure_single_port_interface(self.ports[1])
                logger.info(
                    f"Single-port interface configured on {self.base_interface}"
                )
            except Exception as e:
                logger.error(
                    f"Failed to configure single-port interface "
                    f"{self.base_interface}: {e}"
                )
                self._initialized = True
                return False
            self._initialized = True
            return True

        # Setup management interface first (for switch communication)
        if self.management.enabled:
            try:
                await self._setup_management_interface()
                logger.info(f"Management interface configured: {self.management.ip}")
            except Exception as e:
                logger.error(f"Failed to setup management interface: {e}")
                # Continue anyway - management might be configured externally

        logger.info(f"Setting up {self.num_ports} VLAN interfaces...")

        failed_ports = []
        for port_num, config in self.ports.items():
            if not config.enabled:
                continue

            try:
                # Create VLAN interface
                await self._create_vlan_interface(config)
                logger.info(f"Created {config.interface_name} for port {port_num}")

            except Exception as e:
                logger.error(f"Failed to setup port {port_num}: {e}")
                failed_ports.append(port_num)
                # Continue to set up remaining ports instead of failing entirely

        if failed_ports:
            logger.warning(f"Failed to setup ports: {failed_ports}")

        self._initialized = True
        return len(failed_ports) == 0

    async def _configure_single_port_interface(self, config: PortConfig) -> None:
        """Configure the base interface for single-port mode.

        Brings the interface up and assigns vendor link-local source IPs so
        the kernel has routes for 169.254.x.x / 192.168.1.x / 192.168.88.x
        when probing devices.
        """
        interface = config.interface_name
        await self._run_cmd(["ip", "link", "set", interface, "up"], check=False)

        await self._run_cmd([
            "ip", "addr", "replace",
            f"{config.local_ip}/{self._netmask_to_cidr(config.netmask)}",
            "dev", interface,
        ])

        if config.secondary_ips:
            for secondary_ip in config.secondary_ips:
                try:
                    await self._run_cmd([
                        "ip", "addr", "replace", secondary_ip, "dev", interface,
                    ])
                    logger.info(f"Added secondary IP {secondary_ip} to {interface}")
                except Exception as e:
                    logger.error(
                        f"Failed to add secondary IP {secondary_ip} "
                        f"to {interface}: {e}"
                    )

    async def _setup_management_interface(self) -> None:
        """Setup management network interface for switch communication.

        This configures the base interface (or a VLAN subinterface) with
        a management IP that the MikroTik switch can reach to send webhooks.
        """
        mgmt = self.management

        if mgmt.vlan:
            # Use a VLAN subinterface for management
            interface = f"{self.base_interface}.{mgmt.vlan}"
            # Create VLAN interface if needed
            if not Path(f"/sys/class/net/{interface}").exists():
                cmd = ["ip", "link", "add", "link", self.base_interface,
                       "name", interface, "type", "vlan", "id", str(mgmt.vlan)]
                await self._run_cmd(cmd)
            await self._run_cmd(["ip", "link", "set", interface, "up"])
        else:
            # Use base interface directly (native/untagged traffic)
            interface = self.base_interface
            # Ensure base interface is up
            await self._run_cmd(["ip", "link", "set", interface, "up"], check=False)

        # Assign management IP
        cidr = self._netmask_to_cidr(mgmt.netmask)
        await self._run_cmd([
            "ip", "addr", "replace",
            f"{mgmt.ip}/{cidr}",
            "dev", interface
        ])
        logger.info(f"Configured management IP {mgmt.ip}/{cidr} on {interface}")

        # Pin a host route for the switch IP via the management interface.
        # Detection probes ping 192.168.88.1 on provisioning VLANs (looking
        # for MikroTik devices) which can create kernel route-cache entries
        # that hijack management traffic away from VLAN 1990.  A pinned /32
        # route prevents that.
        if mgmt.switch_ip:
            await self._run_cmd([
                "ip", "route", "replace",
                f"{mgmt.switch_ip}/32",
                "dev", interface,
                "src", mgmt.ip,
            ])
            logger.info(f"Pinned management route {mgmt.switch_ip}/32 via {interface}")

        # Note: We don't set a default route here. The management VLAN is only
        # for switch-to-Pi communication. Internet access comes via DHCP on
        # the base interface (native VLAN).

    async def _create_vlan_interface(self, config: PortConfig) -> None:
        """Create a VLAN subinterface."""
        interface = config.interface_name
        vlan_id = config.vlan_id

        # Check if interface already exists
        if Path(f"/sys/class/net/{interface}").exists():
            logger.debug(f"Interface {interface} already exists")
        else:
            # Create VLAN interface
            cmd = ["ip", "link", "add", "link", self.base_interface,
                   "name", interface, "type", "vlan", "id", str(vlan_id)]
            await self._run_cmd(cmd)

        # Bring interface up
        await self._run_cmd(["ip", "link", "set", interface, "up"])

        # Assign IP address - use "replace" to handle existing addresses
        # This avoids the "File exists" error when IP is already assigned
        await self._run_cmd([
            "ip", "addr", "replace",
            f"{config.local_ip}/{self._netmask_to_cidr(config.netmask)}",
            "dev", interface
        ])

        # Add secondary IPs for other device types (e.g., Tarana at 169.254.100.x)
        if config.secondary_ips:
            logger.info(f"Adding {len(config.secondary_ips)} secondary IPs to {interface}")
            # Remove stale MikroTik /32 source IPs so we can safely rotate to per-port values.
            desired_mikrotik = {ip for ip in config.secondary_ips if ip.startswith("192.168.88.") and ip.endswith("/32")}
            if desired_mikrotik:
                await self._prune_stale_mikrotik_source_ips(interface, desired_mikrotik)
            for secondary_ip in config.secondary_ips:
                try:
                    await self._run_cmd([
                        "ip", "addr", "replace",
                        secondary_ip,
                        "dev", interface
                    ])
                    logger.info(f"Added secondary IP {secondary_ip} to {interface}")
                except Exception as e:
                    logger.error(f"Failed to add secondary IP {secondary_ip} to {interface}: {e}")

    async def _prune_stale_mikrotik_source_ips(self, interface: str, keep: set[str]) -> None:
        """Delete stale 192.168.88.x/32 addresses on an interface."""
        try:
            proc = await self._run_cmd(
                ["ip", "-4", "-o", "addr", "show", "dev", interface],
                check=False,
            )
            if proc.returncode != 0:
                return
            for line in proc.stdout.decode().splitlines():
                parts = line.split()
                if "inet" not in parts:
                    continue
                cidr = parts[parts.index("inet") + 1]
                if cidr in keep:
                    continue
                if cidr.startswith("192.168.88.") and cidr.endswith("/32"):
                    await self._run_cmd(["ip", "addr", "del", cidr, "dev", interface], check=False)
                    logger.info(f"Removed stale MikroTik source IP {cidr} from {interface}")
        except Exception as e:
            logger.debug(f"Failed pruning stale MikroTik source IPs on {interface}: {e}")

    async def _run_cmd(self, cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        """Run a shell command."""
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)

        if check and proc.returncode != 0:
            raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{stderr.decode()}")

        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)

    def _netmask_to_cidr(self, netmask: str) -> int:
        """Convert netmask to CIDR notation."""
        return sum(bin(int(x)).count('1') for x in netmask.split('.'))

    async def cleanup(self) -> None:
        """Stop monitoring. VLAN interfaces are left in place to avoid a race
        condition where the old process deletes interfaces after a new process
        has already recreated them during a service restart.  setup() handles
        existing interfaces idempotently via 'ip addr replace'."""
        self._running = False

    def on_device_detected(
        self,
        callback: Callable[[int, str, Optional[str]], Awaitable[None]]
    ) -> None:
        """Register callback for device detection.

        Callback receives: (port_number, device_type, device_ip).
        device_ip may be None for passively-detected vendors (e.g., Evolution
        Digital) that have no reachable management IP. Callers should read
        device_mac from port_states[port_number] when ip is None.
        """
        self._on_device_detected.append(callback)

    def on_device_in_bootp(
        self,
        callback: Callable[[int, str], Awaitable[None]]
    ) -> None:
        """Register callback for "MikroTik device in BOOTP / Netinstall mode".

        Callback receives: (port_number, client_mac). Fired when the per-port
        BOOTP sniffer captures a BOOTP request frame, after the same
        provisioning-attempted / reprovision-cooldown gates that
        on_device_detected uses.
        """
        self._on_device_in_bootp.append(callback)

    def arm_netinstall(self, port_num: int, version: str, expires_at: float) -> bool:
        """Arm one clean Netinstall selection unless the port is busy."""
        with self._netinstall_selection_lock:
            state = self.port_states.get(port_num)
            if state is None or state.provisioning:
                return False
            state.netinstall_class = "clean"
            state.netinstall_version = version
            state.netinstall_expires_at = expires_at
            state.clean_netinstall_blocked = False
            return True

    def take_netinstall_selection(self, port_num: int) -> Optional[Tuple[str, str]]:
        """Atomically consume a live selection and claim the port."""
        with self._netinstall_selection_lock:
            state = self.port_states.get(port_num)
            if state is None or state.provisioning:
                return None
            if state.netinstall_class != "clean" or not state.netinstall_version:
                return None
            selected = (state.netinstall_class, state.netinstall_version)
            expired = state.netinstall_expires_at is None or state.netinstall_expires_at <= time.time()
            state.netinstall_class = None
            state.netinstall_version = None
            state.netinstall_expires_at = None
            if expired:
                state.clean_netinstall_blocked = True
                return None
            state.provisioning = True
            state.clean_netinstall_blocked = True
            return selected

    def cancel_netinstall(self, port_num: int) -> bool:
        with self._netinstall_selection_lock:
            state = self.port_states.get(port_num)
            if state is None or state.provisioning:
                return False
            state.netinstall_class = None
            state.netinstall_version = None
            state.netinstall_expires_at = None
            state.clean_netinstall_blocked = False
            return True

    BOOTP_SNIFF_WINDOW_SEC = 60
    async def start_bootp_listeners(self) -> None:
        """Spawn one long-running BOOTP sniffer per enabled port.

        Each task loops on `sniff_for_bootp_request` with a short window,
        firing the registered callbacks (gated by provisioning state and
        reprovision cooldown) on every captured request. Devices in BOOTP
        mode retransmit roughly every second, so any window that brackets
        the listening period will catch at least one frame.
        """
        from .fingerprint import DeviceFingerprinter
        for port_num, config in self.ports.items():
            if not config.enabled:
                continue
            if port_num in self._bootp_listener_tasks:
                continue
            task = asyncio.create_task(
                self._bootp_listener_loop(port_num, config.interface_name)
            )
            self._bootp_listener_tasks[port_num] = task
            logger.info(f"BOOTP listener started for port {port_num} ({config.interface_name})")

    async def _bootp_listener_loop(self, port_num: int, interface: str) -> None:
        """Sniff for BOOTP requests on a single port VLAN until shutdown.

        On every captured client MAC, applies the same idempotency gates as
        `_detect_device_on_port`:
          - port not already provisioning
          - `provision_attempted` not set, OR a different MAC arrived
          - not within `REPROVISION_COOLDOWN` of last successful provision
            (cooldown bypassed if the MAC differs from last_provisioned_mac)
        """
        from .fingerprint import DeviceFingerprinter

        fp = DeviceFingerprinter(interface=interface)
        while self._running:
            try:
                mac = await fp.sniff_for_bootp_request(
                    interface=interface,
                    timeout_sec=self.BOOTP_SNIFF_WINDOW_SEC,
                )
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.warning(f"BOOTP sniff error on port {port_num}: {e}")
                await asyncio.sleep(2)
                continue

            if not mac:
                continue

            state = self.port_states.get(port_num)
            if state is None:
                continue

            # Don't run destructive netinstall on non-MikroTik devices. BOOTP
            # isn't MikroTik-exclusive — Ubiquiti Wave U-Boot transmits BOOTP
            # during boot too. Two gates:
            #   (a) if the port is fingerprinted as a known non-MikroTik vendor,
            #       never netinstall — a live fingerprint always wins.
            #   (b) otherwise require a MikroTik MAC OUI before firing.
            # Gate (b) is UNCONDITIONAL — it does not exempt device_type ==
            # "mikrotik". A stale "mikrotik" tag can linger on a port from a
            # previous MikroTik that was netinstalled here (set on a prior fire
            # below, and not cleared when that unit was removed); it must not
            # authorize a destructive flash of a *different* device. In the
            # BOOTP/netinstall window a MikroTik can't be fingerprinted (no
            # services are up), so a pre-fire device_type == "mikrotik" is
            # always a stale/auto tag, never a trustworthy live fingerprint.
            # Trade-off: a genuine MikroTik with a non-MikroTik OUI MAC won't
            # auto-trigger — the operator can still netinstall it manually.
            if state.device_type is not None and state.device_type != "mikrotik":
                logger.info(
                    f"Auto-Netinstall: BOOTP from {mac} on port {port_num} ignored — "
                    f"port fingerprinted as {state.device_type}, not MikroTik"
                )
                continue
            if not is_mikrotik_oui(mac):
                logger.info(
                    f"Auto-Netinstall: BOOTP from {mac} on port {port_num} ignored — "
                    f"MAC OUI is not MikroTik"
                )
                continue

            if state.provisioning:
                logger.debug(
                    f"Port {port_num} BOOTP from {mac} ignored — provisioning in flight"
                )
                continue

            if state.clean_netinstall_blocked:
                logger.info("BOOTP on port %s ignored during clean Netinstall window", port_num)
                continue

            # A successful run intentionally preserves COMPLETE/checklist state
            # through a short reboot grace window. A different, trusted
            # MikroTik MAC means the operator has already replaced the unit;
            # clear the old run immediately instead of making the replacement
            # inherit that grace-period state.
            self._reset_run_state_if_replaced(port_num, mac)

            # If the same unit is still advertising BOOTP after a fired
            # Netinstall, do not automatically reflash it again. Require a
            # physical remove/reinsert (which clears port state) or a
            # different MAC. This prevents a stuck reset/BOOTP unit from
            # looping destructive flash attempts.
            if (
                state.last_bootp_fired_at is not None
                and state.last_bootp_fired_mac is not None
                and mac.lower() == state.last_bootp_fired_mac.lower()
            ):
                elapsed = int(time.time() - state.last_bootp_fired_at)
                logger.info(
                    f"Auto-Netinstall: BOOTP from {mac} on port {port_num} ignored — "
                    f"already attempted {elapsed}s ago; remove/reinsert device before retry"
                )
                continue

            if state.provision_attempted:
                # Already tried for the current device — only fire again if
                # the BOOTP MAC differs from what we last attempted.
                if state.last_provisioned_mac and mac.lower() == state.last_provisioned_mac.lower():
                    logger.debug(
                        f"Port {port_num} BOOTP from {mac} ignored — provision already attempted "
                        f"for this MAC"
                    )
                    continue
                # Different MAC means a new device — reset attempted flag.
                state.provision_attempted = False

            in_cooldown = (
                state.last_provisioned_at is not None
                and time.time() - state.last_provisioned_at < self.REPROVISION_COOLDOWN
            )
            same_device = (
                state.last_provisioned_mac is None
                or mac.lower() == state.last_provisioned_mac.lower()
            )
            if in_cooldown and same_device:
                elapsed = int(time.time() - state.last_provisioned_at)
                remaining = int(self.REPROVISION_COOLDOWN - elapsed)
                logger.info(
                    f"Auto-Netinstall: BOOTP request from {mac} on port {port_num} ignored — "
                    f"recently provisioned {elapsed}s ago, cooldown {remaining}s remaining"
                )
                state.provision_attempted = True
                continue
            if in_cooldown and not same_device:
                logger.info(
                    f"Auto-Netinstall: BOOTP from new MAC {mac} on port {port_num} "
                    f"(previously provisioned {state.last_provisioned_mac}) — bypassing cooldown"
                )

            logger.info(
                f"Auto-Netinstall: BOOTP request from {mac} on port {port_num} — firing callbacks"
            )
            # Tag the port as MikroTik so the UI shows the vendor immediately,
            # before fingerprinting can succeed (device is in BOOTP/netinstall mode).
            if state.device_type is None:
                state.device_type = "mikrotik"
            # Always reflect the MAC actually being netinstalled — a different
            # device may have replaced a prior one on this port, and a stale
            # device_mac would mislead the UI/status.
            state.device_mac = mac
            state.provision_attempted = True
            state.last_bootp_fired_at = time.time()
            state.last_bootp_fired_mac = mac
            for callback in self._on_device_in_bootp:
                try:
                    await callback(port_num, mac)
                except Exception as e:
                    logger.error(f"BOOTP callback error on port {port_num}: {e}")

    async def stop_bootp_listeners(self) -> None:
        """Cancel any running BOOTP listener tasks."""
        for port_num, task in list(self._bootp_listener_tasks.items()):
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
        self._bootp_listener_tasks.clear()

    async def start_monitoring(self) -> None:
        """Start monitoring ports for new devices."""
        if not self._initialized:
            await self.setup()

        self._running = True
        logger.info("Starting port monitoring...")

        while self._running:
            await self._check_all_ports_parallel()
            await asyncio.sleep(2)

    async def stop_monitoring(self) -> None:
        """Stop port monitoring."""
        self._running = False

    # Interval between switch-state reconciles. The MikroTik port-monitor
    # script only fires on *edge changes* and keeps its own lastState globals,
    # so if either side restarts or a transition is dropped, the provisioner
    # and switch can desync. This loop closes that gap.
    SWITCH_RECONCILE_INTERVAL_SEC = 15

    async def start_switch_reconcile_loop(self) -> None:
        """Periodically query the MikroTik switch and correct drifted link state.

        Webhooks from the switch remain authoritative for fast updates; this
        loop just catches missed edges.
        """
        mgmt = self.management
        if not mgmt.switch_ip or not mgmt.switch_username or not mgmt.switch_password:
            logger.info("Switch reconcile disabled: missing switch credentials")
            return
        try:
            import librouteros  # type: ignore  # noqa: F401
        except ImportError:
            logger.warning("Switch reconcile disabled: librouteros not installed")
            return

        logger.info(
            f"Starting switch-state reconcile loop "
            f"(every {self.SWITCH_RECONCILE_INTERVAL_SEC}s against {mgmt.switch_ip})"
        )
        while self._running:
            try:
                await self._reconcile_with_switch()
            except Exception as e:
                logger.debug(f"Switch reconcile iteration failed: {e}")
            await asyncio.sleep(self.SWITCH_RECONCILE_INTERVAL_SEC)

    async def _reconcile_with_switch(self) -> None:
        """Query switch for running state and re-feed missed link events."""
        import librouteros  # type: ignore
        mgmt = self.management

        def _fetch() -> Dict[str, bool]:
            api = librouteros.connect(
                host=mgmt.switch_ip,
                username=mgmt.switch_username,
                password=mgmt.switch_password,
                timeout=3.0,
            )
            running: Dict[str, bool] = {}
            try:
                for row in api.path("/interface/ethernet").select():
                    name = str(row.get("name", ""))
                    if name.startswith("ether"):
                        running[name] = bool(row.get("running", False))
            finally:
                try:
                    api.close()
                except Exception:
                    pass
            return running

        loop = asyncio.get_event_loop()
        running = await loop.run_in_executor(None, _fetch)
        if not running:
            return

        for switch_port, is_running in running.items():
            port_num = self._map_switch_port_to_port_num(switch_port)
            if port_num is None or port_num not in self.port_states:
                continue
            state = self.port_states[port_num]
            # Don't interfere with a port that is actively provisioning —
            # the grace-period logic in handle_switch_port_event handles
            # expected reboots and flaps during that window.
            if state.provisioning:
                continue
            if state.link_up == is_running:
                continue
            logger.info(
                f"Switch reconcile: port {port_num} drift — "
                f"provisioner had link_up={state.link_up}, switch reports running={is_running}"
            )
            await self.handle_switch_port_event(
                switch_port=switch_port,
                link_up=is_running,
                speed=None,
            )
            # If reconcile just drove the link down, the grace period used
            # by _clear_port_state_on_disconnect preserved last_result /
            # checklist for a 3-min "device changed networks" window. That
            # grace only makes sense for webhook-driven disconnects; when
            # the switch itself reports no link, nothing is plugged in and
            # the lingering "COMPLETE" state is misleading.
            if not is_running:
                state.last_result = None
                state.last_error = None
                state.needs_credentials = False
                state.provision_attempted = False
                state.provisioning_ended = None
                self.reset_checklist(port_num)
                self.clear_device_mode(port_num)

    # Grace period after provisioning before marking device as disconnected (seconds)
    PROVISIONING_GRACE_PERIOD = 180  # 3 minutes for firmware updates
    # Cooldown after successful provisioning — suppress auto-reprovision on
    # watchdog reboots or brief outages (all device types).
    REPROVISION_COOLDOWN = 1800  # 30 minutes
    # Number of consecutive ping failures before marking device disconnected
    PING_FAILURE_THRESHOLD = 3
    # Maximum time to wait after link-up for device boot (seconds)
    BOOT_WAIT_MAX_SECONDS = 120
    # Time to wait after device responds to ping before detection (seconds)
    # Allows web server to fully initialize after device is reachable
    BOOT_WAIT_AFTER_PING = 10

    async def _check_all_ports_parallel(self) -> None:
        """Check all ports for link status and devices in parallel."""
        import time
        current_time = time.time()

        # Single-port mode has no switch webhook to drive link_up. Poll the
        # kernel carrier state for the base interface and feed any transition
        # through the same state machine the webhook uses.
        if not self.setup_vlans:
            await self._poll_single_port_link_state()

        # Collect ports to check and their states
        ports_to_ping = []
        ports_to_detect = []
        ports_to_boot_ping = []  # Ports waiting for boot that need ping check

        for port_num, config in self.ports.items():
            if not config.enabled:
                continue

            state = self.port_states[port_num]

            # Skip ports currently being provisioned
            if state.provisioning:
                continue

            # Check if waiting for device boot
            if state.waiting_for_boot:
                if state.boot_wait_until and current_time >= state.boot_wait_until:
                    # Boot wait is over
                    state.waiting_for_boot = False
                    state.boot_wait_until = None
                    state.boot_ping_responded = False
                    if state.link_up:
                        logger.info(f"Port {port_num} boot wait complete, starting detection")
                        ports_to_detect.append((port_num, config))
                    else:
                        # Link never came back — device was truly disconnected
                        logger.info(f"Port {port_num} boot wait complete but no link, clearing state")
                        self._clear_port_state_on_disconnect(port_num)
                elif not state.boot_ping_responded:
                    # Still waiting - ping to check if device is up
                    ports_to_boot_ping.append((port_num, config, state))
                    remaining = int(state.boot_wait_until - current_time) if state.boot_wait_until else 0
                    logger.debug(f"Port {port_num} waiting for boot, {remaining}s remaining")
                else:
                    # Ping responded, just waiting for web server init
                    remaining = int(state.boot_wait_until - current_time) if state.boot_wait_until else 0
                    logger.debug(f"Port {port_num} ping OK, waiting {remaining}s for web init")
                continue

            # Check if in grace period after provisioning
            in_grace_period = (
                state.provisioning_ended is not None and
                current_time - state.provisioning_ended < self.PROVISIONING_GRACE_PERIOD
            )

            # A disconnect inside the grace window preserves last_result so the
            # UI keeps COMPLETE while a device that just changed networks comes
            # back. Once grace expires with the link still down, nothing else
            # re-enters _clear_port_state_on_disconnect, so the badge would
            # otherwise linger forever. Run the post-grace half of the cleanup.
            if (
                not state.link_up
                and state.last_result is not None
                and state.provisioning_ended is not None
                and not in_grace_period
            ):
                logger.info(f"Port {port_num} clearing stale post-grace last_result")
                state.last_result = None
                state.last_error = None
                state.needs_credentials = False
                state.provision_attempted = False
                state.provisioning_ended = None
                state.last_bootp_fired_at = None
                state.last_bootp_fired_mac = None
                self.reset_checklist(port_num)
                self.clear_device_mode(port_num)
                try:
                    from provisioner.web.websocket import notify_port_change
                    port_status = self._get_single_port_status(port_num)
                    asyncio.create_task(notify_port_change(port_num, port_status))
                except Exception as e:
                    logger.debug(f"Failed to broadcast post-grace clear: {e}")
                continue

            if state.device_detected and state.device_ip:
                # Device was detected - ping to verify it's still there
                if not in_grace_period:
                    ports_to_ping.append((port_num, config, state))
            else:
                # No device detected - try to detect
                ports_to_detect.append((port_num, config))

        # Ping detected devices in parallel
        if ports_to_ping:
            async def ping_check(port_num: int, config: PortConfig, state: PortState) -> None:
                """Ping a device and update state."""
                if await self._device_present(config.interface_name, state):
                    # Device responded - reset failure counter
                    state.ping_failures = 0
                    state.last_seen = time.time()
                else:
                    # Device didn't respond
                    state.ping_failures += 1
                    if state.ping_failures >= self.PING_FAILURE_THRESHOLD:
                        logger.info(f"Port {port_num} device disconnected (no ping response)")
                        self._clear_port_state_on_disconnect(port_num)

            ping_tasks = [
                ping_check(port_num, config, state)
                for port_num, config, state in ports_to_ping
            ]
            await asyncio.gather(*ping_tasks, return_exceptions=True)

        # Ping devices during boot wait to detect when they're responsive
        if ports_to_boot_ping:
            logger.info(f"Boot-pinging ports: {[p[0] for p in ports_to_boot_ping]}")

            async def boot_ping_check(port_num: int, config: PortConfig, state: PortState) -> None:
                """Ping device during boot wait to detect when it's up."""
                # Try known device IPs for boot detection — derived from
                # the vendor-IP registry (Story 4 / #74), historical order
                # preserved.
                ips_to_try = DeviceLinkLocalIP.BOOT_PING
                for ip in ips_to_try:
                    # Skip ARP fallback during boot ping — we just need a
                    # quick liveness check, not thorough MikroTik detection.
                    if await self._ping_device(config.interface_name, ip, arp_fallback=False):
                        # Device responded! Set timer for web server init
                        state.boot_ping_responded = True
                        state.boot_wait_until = time.time() + self.BOOT_WAIT_AFTER_PING
                        remaining = int(state.boot_wait_until - time.time())
                        logger.info(f"Port {port_num} device responded to ping at {ip}, waiting {remaining}s for web server")
                        break

            boot_ping_tasks = [
                boot_ping_check(port_num, config, state)
                for port_num, config, state in ports_to_boot_ping
            ]
            await asyncio.gather(*boot_ping_tasks, return_exceptions=True)

        # Detect devices on ports without detected devices
        if ports_to_detect:
            detection_tasks = [
                self._detect_device_on_port(port_num)
                for port_num, config in ports_to_detect
            ]
            await asyncio.gather(*detection_tasks, return_exceptions=True)

    async def _check_link_status(self, interface: str) -> bool:
        """Check if interface has link."""
        carrier_path = f"/sys/class/net/{interface}/carrier"
        try:
            with open(carrier_path, "r") as f:
                return f.read().strip() == "1"
        except (FileNotFoundError, OSError):
            return False

    async def _poll_single_port_link_state(self) -> None:
        """Poll carrier state for the single-port base interface.

        Single-port mode has no managed switch sending webhooks, so
        `state.link_up` is otherwise never set. On every change we route the
        transition through `handle_switch_port_event` to reuse its boot-wait,
        grace-period, link-events-buffer, and WebSocket broadcast logic.
        Without this, passive vendor detection (Evolution Digital) silently
        fails because its `state.link_up` guard never becomes true.
        """
        config = self.ports.get(1)
        if not config:
            return
        state = self.port_states.get(1)
        if not state:
            return

        current_link = await self._check_link_status(config.interface_name)
        if current_link == state.link_up:
            return

        # Reuse the switch-event handler — same state machine, same broadcasts.
        # "ether1" is what _map_switch_port_to_port_num maps to port 1.
        try:
            await self.handle_switch_port_event("ether1", current_link, speed=None)
        except Exception as e:
            logger.warning(f"Carrier-poll link update failed: {e}")

    async def _detection_candidates(self, interface: str):
        """Try verified leases before defaults that an upstream router may answer."""
        from .handler_manager import HandlerManager

        for device_type, handler in HandlerManager.HANDLER_MAP.items():
            rediscover = getattr(handler, "rediscover_device", None)
            if rediscover:
                try:
                    match = await rediscover(interface)
                except (OSError, ValueError) as exc:
                    logger.warning("Cannot rediscover device on %s: %s", interface, exc)
                    raise
                if match:
                    ip, mac = match
                    yield ip, [device_type.value], mac
                    return
        for ip, possible_types in DeviceLinkLocalIP.ALL:
            yield ip, possible_types, None

    async def _detect_device_on_port(self, port_num: int) -> None:
        """Detect what device is connected to a port."""
        config = self.ports[port_num]
        state = self.port_states[port_num]

        ips_to_try = [ip for ip, _ in DeviceLinkLocalIP.ALL]
        logger.info(f"Detecting device on port {port_num} ({config.interface_name}), trying IPs: {ips_to_try}")

        # Passive fingerprint FIRST: Evolution Digital refurb routers answer
        # ARP for 169.254.100.1 on their LAN side (same address Tarana uses),
        # so a pure IP probe mis-classifies them as Tarana. Sniff the VLAN
        # briefly for an ED OUI before any IP probe; if seen, short-circuit
        # to ED qualification. Real Tarana MACs aren't in the ED allowlist,
        # so genuine Tarana devices fall through unchanged.
        try:
            # 10s window: ED routers retry cloud-registration ~every 146s with
            # brief link drops; a 4s sniff often coincided with a flap and
            # captured zero frames before another OUI ever transmitted.
            await self._try_passive_detection(port_num, config, state, timeout_sec=10)
            if state.device_detected:
                return
        except Exception as e:
            logger.debug(f"Passive detection on port {port_num} failed: {e}")

        async for device_ip, possible_types, verified_mac in self._detection_candidates(config.interface_name):
            if verified_mac or await self._ping_device(config.interface_name, device_ip):
                logger.info(f"Device responding at {device_ip} on port {port_num}")

                # Identify exact type by probing
                device_type = await self._identify_device_type(
                    config.interface_name,
                    device_ip,
                    possible_types
                )

                if device_type:
                    # Resolve identity before consulting provision_attempted.
                    # During the post-success reboot grace, that flag belongs
                    # to the previous unit. A different MAC must clear the
                    # preserved run so a rapid bench swap can proceed.
                    current_mac = verified_mac or await self._lookup_neighbor_mac(
                        config.interface_name,
                        device_ip,
                    )
                    self._reset_run_state_if_replaced(port_num, current_mac)

                    state.link_up = True
                    state.device_detected = True
                    state.device_type = device_type
                    state.device_ip = device_ip
                    self.record_event(port_num, "device_detected", "Device detected", detail=str(device_type))
                    if current_mac:
                        state.device_mac = current_mac
                    state.last_seen = asyncio.get_event_loop().time()

                    logger.info(f"Detected {device_type} on port {port_num}")

                    # Notify callbacks only if provisioning hasn't been attempted yet
                    if not state.provision_attempted:
                        # Check reprovision cooldown — skip auto-provision if
                        # this device was successfully provisioned recently
                        # (e.g. watchdog reboot, brief power cycle). A MAC
                        # change means a different physical device; bypass
                        # the cooldown in that case.
                        import time as _time
                        in_cooldown = (
                            state.last_provisioned_at is not None
                            and _time.time() - state.last_provisioned_at < self.REPROVISION_COOLDOWN
                        )
                        same_device = (
                            state.last_provisioned_mac is None
                            or current_mac is None
                            or current_mac.lower() == state.last_provisioned_mac.lower()
                        )
                        # A refused login is not a successful provision. The
                        # device returns after a reset, so do not wait.
                        if state.result_reason == RESULT_LOGIN_FAILED:
                            in_cooldown = False
                        if in_cooldown and same_device:
                            elapsed = int(_time.time() - state.last_provisioned_at)
                            remaining = int(self.REPROVISION_COOLDOWN - elapsed)
                            logger.info(
                                f"Port {port_num} skipping auto-provision "
                                f"(recently provisioned {elapsed}s ago, cooldown {remaining}s remaining)"
                            )
                            state.provision_attempted = True
                        else:
                            if in_cooldown and not same_device:
                                logger.info(
                                    f"Port {port_num} new device ({current_mac}) replaced "
                                    f"previously provisioned {state.last_provisioned_mac} — "
                                    f"bypassing cooldown"
                                )
                            state.provision_attempted = True
                            for callback in self._on_device_detected:
                                try:
                                    await callback(port_num, device_type, device_ip)
                                except Exception as e:
                                    logger.error(f"Callback error: {e}")
                    else:
                        logger.debug(f"Port {port_num} provisioning already attempted, skipping callback")

                    return

        # Fallback: probe additional common MikroTik LAN defaults only if
        # standard default probes didn't identify anything.
        for device_ip in DeviceLinkLocalIP.MIKROTIK_FALLBACKS:
            ping_result = await self._ping_device(config.interface_name, device_ip)
            if not ping_result:
                continue

            logger.info(f"Device responding at MikroTik fallback {device_ip} on port {port_num}")
            device_type = await self._identify_device_type(
                config.interface_name,
                device_ip,
                ["mikrotik"],
            )
            if device_type:
                current_mac = await self._lookup_neighbor_mac(
                    config.interface_name,
                    device_ip,
                )
                self._reset_run_state_if_replaced(port_num, current_mac)

                state.link_up = True
                state.device_detected = True
                state.device_type = device_type
                state.device_ip = device_ip
                self.record_event(port_num, "device_detected", "Device detected", detail=str(device_type))
                if current_mac:
                    state.device_mac = current_mac
                state.last_seen = asyncio.get_event_loop().time()

                logger.info(f"Detected {device_type} on port {port_num} via fallback IP {device_ip}")

                # Notify callbacks only if provisioning hasn't been attempted yet
                if not state.provision_attempted:
                    state.provision_attempted = True
                    for callback in self._on_device_detected:
                        try:
                            await callback(port_num, device_type, device_ip)
                        except Exception as e:
                            logger.error(f"Callback error: {e}")
                else:
                    logger.debug(f"Port {port_num} provisioning already attempted, skipping callback")

                return

        # Single-port mode only: ARP-sweep the configured DHCP subnet for
        # devices that arrive at addresses outside the vendor link-local list
        # (e.g. a router already DHCP'd to 192.168.1.x). VLAN-mode deployments
        # have no DHCP server on per-port VLANs, so this is skipped there.
        if self._simple_subnet and not self.setup_vlans:
            if await self._detect_via_subnet_scan(port_num, config, state):
                return

        logger.warning(f"No known device detected on port {port_num}")

    async def _detect_via_subnet_scan(
        self,
        port_num: int,
        config: PortConfig,
        state: PortState,
    ) -> bool:
        """ARP-sweep the simple-mode subnet and try to fingerprint any responder.

        Returns True if a device was detected and callbacks fired.
        """
        try:
            from scapy.all import ARP, Ether, srp, conf
        except ImportError:
            logger.debug("scapy not available; subnet scan skipped")
            return False

        conf.verb = 0
        interface = config.interface_name
        subnet = self._simple_subnet
        logger.info(f"Subnet ARP sweep on {interface} for {subnet}")

        def _do_scan():
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
            ans, _ = srp(pkt, timeout=3, iface=interface, verbose=False)
            return [(r.psrc, r.hwsrc.upper()) for _, r in ans]

        try:
            loop = asyncio.get_event_loop()
            results = await asyncio.wait_for(
                loop.run_in_executor(None, _do_scan), timeout=10,
            )
        except Exception as e:
            logger.debug(f"Subnet ARP sweep failed: {e}")
            return False

        # Skip our own source IPs on the interface — they will answer the sweep.
        local_ips = await self._get_interface_ips(interface)

        for device_ip, device_mac in results:
            if device_ip in local_ips:
                continue
            device_type = await self._identify_device_type(interface, device_ip, [])
            if not device_type:
                continue

            self._reset_run_state_if_replaced(port_num, device_mac)

            state.link_up = True
            state.device_detected = True
            state.device_type = device_type
            state.device_ip = device_ip
            self.record_event(port_num, "device_detected", "Device detected", detail=str(device_type))
            state.device_mac = device_mac
            state.last_seen = asyncio.get_event_loop().time()
            logger.info(
                f"Detected {device_type} at {device_ip} on port {port_num} via subnet sweep"
            )

            if not state.provision_attempted:
                state.provision_attempted = True
                for callback in self._on_device_detected:
                    try:
                        await callback(port_num, device_type, device_ip)
                    except Exception as e:
                        logger.error(f"Callback error: {e}")
            return True

        return False

    async def _get_interface_ips(self, interface: str) -> set[str]:
        """Return the set of IPv4 addresses currently assigned to an interface."""
        try:
            proc = await self._run_cmd(
                ["ip", "-4", "-o", "addr", "show", "dev", interface],
                check=False,
            )
            if proc.returncode != 0:
                return set()
            ips = set()
            for line in proc.stdout.decode().splitlines():
                parts = line.split()
                if "inet" in parts:
                    cidr = parts[parts.index("inet") + 1]
                    ips.add(cidr.split("/")[0])
            return ips
        except Exception:
            return set()

    async def _try_passive_detection(
        self,
        port_num: int,
        config: PortConfig,
        state: PortState,
        timeout_sec: int = 8,
    ) -> None:
        """Passive MAC-based fingerprint for vendors with no management IP.

        Currently matches Evolution Digital refurb routers by OUI allowlist.
        """
        from .fingerprint import DeviceFingerprinter, DeviceType, is_evolution_digital_mac

        # Don't sniff (or trust frames from) a port whose switch hasn't
        # reported link-up. A misconfigured switch — or a router transmitting
        # tagged frames on multiple VLANs — can leak the device's MAC onto
        # other VLAN sub-interfaces, which previously created phantom
        # "detected" entries on ports that had no cable plugged in.
        if not state.link_up:
            return

        # Read the Pi's MAC on this VLAN once so tcpdump can filter it out.
        pi_mac = None
        try:
            with open(f"/sys/class/net/{config.interface_name}/address", "r") as f:
                pi_mac = f.read().strip() or None
        except OSError:
            pass

        fp = DeviceFingerprinter(interface=config.interface_name)
        mac = await fp.sniff_for_known_mac(
            interface=config.interface_name,
            timeout_sec=timeout_sec,
            pi_mac=pi_mac,
        )
        if not mac:
            return

        # We only match Evolution Digital for now — sniff_for_known_mac
        # already restricts to the ED OUI allowlist.
        if not is_evolution_digital_mac(mac):
            return

        # Re-check link_up after the (potentially long) sniff window — the
        # switch may have signalled a link-down while we were blocked.
        if not state.link_up:
            logger.info(
                f"Port {port_num} link went down during passive sniff; "
                f"discarding match for {mac}"
            )
            return

        self._reset_run_state_if_replaced(port_num, mac)

        device_type = DeviceType.EVOLUTION_DIGITAL.value
        state.device_detected = True
        state.device_type = device_type
        self.record_event(port_num, "device_detected", "Device detected", detail=device_type)
        state.device_ip = None
        state.device_mac = mac
        state.checklist.mac_address = mac
        state.last_seen = asyncio.get_event_loop().time()

        logger.info(
            f"Passive-detected {device_type} on port {port_num} "
            f"(MAC {mac}, no IP probe)"
        )

        if state.provision_attempted:
            logger.debug(
                f"Port {port_num} provisioning already attempted, skipping callback"
            )
            return

        import time as _time
        in_cooldown = (
            state.last_provisioned_at is not None
            and _time.time() - state.last_provisioned_at < self.REPROVISION_COOLDOWN
        )
        same_device = (
            state.last_provisioned_mac is None
            or mac.lower() == state.last_provisioned_mac.lower()
        )
        if in_cooldown and same_device:
            elapsed = int(_time.time() - state.last_provisioned_at)
            remaining = int(self.REPROVISION_COOLDOWN - elapsed)
            logger.info(
                f"Port {port_num} skipping auto-qualification "
                f"(recently qualified {elapsed}s ago, cooldown {remaining}s remaining)"
            )
            state.provision_attempted = True
            return
        if in_cooldown and not same_device:
            logger.info(
                f"Port {port_num} new device ({mac}) replaced previously "
                f"qualified {state.last_provisioned_mac} — bypassing cooldown"
            )

        state.provision_attempted = True
        for callback in self._on_device_detected:
            try:
                await callback(port_num, device_type, None)
            except Exception as e:
                logger.error(f"Callback error: {e}")

    async def _lookup_neighbor_mac(self, interface: str, ip: str) -> Optional[str]:
        """Look up a device's MAC from the kernel neighbor table.

        Called right after a successful ping so the entry should be fresh.
        Returns None if the neighbor is missing, FAILED, or has no lladdr.
        """
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "ip", "neigh", "show", "dev", interface, ip,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=2)
            line = stdout.decode("utf-8", errors="ignore").strip()
            if not line or "FAILED" in line or "INCOMPLETE" in line:
                return None
            tokens = line.split()
            if "lladdr" in tokens:
                mac = tokens[tokens.index("lladdr") + 1].lower()
                if mac and mac != "00:00:00:00:00:00":
                    return mac
        except asyncio.TimeoutError:
            if proc:
                proc.kill()
                await proc.wait()
        except Exception as e:
            logger.debug(f"Neighbor lookup failed for {ip} on {interface}: {e}")
        return None

    async def _device_present(self, interface: str, state: "PortState") -> bool:
        """Check that a detected device still answers at its current address.

        A device can move off its registered default, for example to a DHCP
        management lease after a wired-mode change. Its handler can still
        require ARP from a given source for that address.
        """
        ip = state.device_ip
        if not any(known_ip == ip for known_ip, _ in DeviceLinkLocalIP.ALL):
            from .handler_manager import HandlerManager
            handler_cls = HandlerManager.handler_class_for(state.device_type)
            source_hook = getattr(handler_cls, "discovery_arp_source", None)
            source_ip = source_hook(ip) if source_hook else None
            if source_ip is not None:
                return await self._arp_probe(
                    interface, ip, source_ip=source_ip, expected_mac=state.device_mac
                )
        return await self._ping_device(interface, ip)

    async def _ping_device(self, interface: str, ip: str, arp_fallback: bool = True) -> bool:
        """Ping a device through a specific interface."""

        # A handler can require ARP for its known addresses when ICMP uses
        # a source-restricted management network or overlaps host routes.
        from .handler_manager import HandlerManager
        for known_ip, candidates in DeviceLinkLocalIP.ALL:
            if known_ip != ip:
                continue
            for device_type in candidates:
                handler_cls = HandlerManager.handler_class_for(device_type)
                source_hook = getattr(handler_cls, "discovery_arp_source", None)
                source_ip = source_hook(ip) if source_hook else None
                if source_ip is not None:
                    return await self._arp_probe(interface, ip, source_ip=source_ip) if arp_fallback else False

        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "ping", "-c", "1", "-W", "2", "-I", interface, ip,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=5)
            if proc.returncode == 0:
                return True
        except asyncio.TimeoutError:
            if proc:
                proc.kill()
                await proc.wait()  # Reap zombie process
        except Exception:
            if proc and proc.returncode is None:
                proc.kill()
                await proc.wait()

        return False

    async def _arp_probe(
        self, interface: str, ip: str, source_ip: Optional[str] = None,
        expected_mac: Optional[str] = None,
    ) -> bool:
        """Probe IP presence via ARP on a specific interface."""
        proc = None
        try:
            cmd = ["arping", "-c", "1", "-w", "2", "-I", interface]
            if source_ip:
                cmd += ["-s", source_ip]
            cmd.append(ip)
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5)
            if proc.returncode == 0:
                # Another client may have taken the old lease.
                if expected_mac and f"[{expected_mac.lower()}]".encode() not in stdout.lower():
                    return False
                logger.info(f"ARP probe hit: {ip} on {interface}")
                return True
            else:
                logger.debug(
                    f"ARP probe miss: {ip} on {interface} rc={proc.returncode} "
                    f"err={stderr.decode().strip()}"
                )
        except Exception as e:
            logger.debug(f"ARP probe error: {ip} on {interface}: {e}")
            if proc and proc.returncode is None:
                proc.kill()
                await proc.wait()
            return False
        return False

    async def _identify_device_type(
        self,
        interface: str,
        ip: str,
        possible_types: List[str]
    ) -> Optional[str]:
        """Identify the exact device type by probing."""
        import aiohttp

        # If only one possible type, return it
        if len(possible_types) == 1:
            return possible_types[0]

        # Need to probe to distinguish (e.g., Cambium vs Tachyon at 169.254.1.1)
        # Use fingerprint module for proper weighted scoring
        try:
            from .fingerprint import identify_device, DeviceType
            fingerprint = await identify_device(ip, timeout=5.0, interface=interface)
            if fingerprint.device_type != DeviceType.UNKNOWN:
                detected = fingerprint.device_type.value
                logger.debug(f"Fingerprint identified {detected} at {ip} via {interface} "
                            f"(confidence: {fingerprint.confidence:.0%})")
                return detected
        except Exception as e:
            logger.debug(f"Fingerprint identification failed: {e}")

        # Fallback: simple HTTP probe with correct priority using curl (interface-bound)
        try:
            for scheme in ["https", "http"]:
                proc = None
                try:
                    url = f"{scheme}://{ip}/"
                    proc = await asyncio.create_subprocess_exec(
                        "curl", "-s", "-k", "-L", "-m", "5",  # -L follows redirects
                        "--interface", interface,
                        "-i",  # Include headers to see Server header
                        url,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)

                    if proc.returncode == 0 and stdout:
                        text = stdout.decode("utf-8", errors="ignore")
                        text_lower = text.lower()

                        # Check Tachyon FIRST (more specific patterns)
                        if any(x in text_lower for x in ["tachyon", "tn30", "tn-30", "xavante"]):
                            return "tachyon"

                        # Check Cambium (but require specific patterns, not just "pmp")
                        if any(x in text_lower for x in ["cambium", "epmp"]):
                            return "cambium"

                        # Check Tarana
                        if any(x in text_lower for x in ["tarana", "g1 node", "g1 base"]):
                            return "tarana"

                except asyncio.TimeoutError:
                    if proc and proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                    continue
                except Exception:
                    if proc and proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                    continue

        except Exception as e:
            logger.debug(f"Device identification error: {e}")

        # Default to first possible type
        return possible_types[0] if possible_types else None

    def get_interface_for_port(self, port_num: int) -> Optional[str]:
        """Get the VLAN interface name for a port."""
        config = self.ports.get(port_num)
        return config.interface_name if config else None

    def get_device_ip_for_port(self, port_num: int) -> Optional[str]:
        """Get the detected device IP for a port."""
        state = self.port_states.get(port_num)
        return state.device_ip if state else None

    def get_available_ports(self) -> List[int]:
        """Get list of ports with devices ready for provisioning."""
        return [
            port_num for port_num, state in self.port_states.items()
            if state.device_detected and not state.provisioning
        ]

    def mark_port_provisioning(
        self,
        port_num: int,
        provisioning: bool = True,
        success: bool = False,
        error: Optional[str] = None,
    ) -> None:
        """Mark a port as currently being provisioned.

        Args:
            port_num: Port number
            provisioning: True if starting, False if ending
            success: If ending, whether provisioning succeeded (for grace period)
            error: Error message if failed
        """
        import time
        if port_num in self.port_states:
            state = self.port_states[port_num]
            state.provisioning = provisioning
            if provisioning:
                state.needs_credentials = False
                state.result_reason = None
                state.reset_instruction = None
                state.run_id = "%d-%d" % (port_num, int(time.time()))
                self.record_event(port_num, "run_started", "Provisioning started", detail=state.device_type)
            if not provisioning:
                # Only start grace period for successful provisioning (firmware updates need reboot time)
                if success:
                    state.provisioning_ended = time.time()
                    state.last_provisioned_at = time.time()
                    state.last_provisioned_mac = state.device_mac
                    state.last_result = "success"
                    state.last_error = None
                    state.needs_credentials = False
                    self.record_event(port_num, "run_finished", "Provisioning complete", status="success")
                else:
                    state.provisioning_ended = None  # No grace period for failures
                    state.last_result = "failed"
                    state.last_error = error
                    self.record_event(port_num, "run_finished", "Provisioning failed", status="failed", detail=error)
                state.ping_failures = 0  # Reset ping failures

    def set_needs_credentials(self, port_num: int, required: bool) -> None:
        """Persist the retry reason across REST and WebSocket reconnects."""
        state = self.port_states.get(port_num)
        if state:
            state.needs_credentials = required
            if required:
                self.record_event(port_num, "credentials_required", "Credentials required")

    def set_result_reason(self, port_num: int, reason: Optional[str]) -> None:
        """Record why the last run failed and resolve the reset instruction.

        The instruction is resolved now, because a link down clears the
        device type and model.
        """
        from .vendor_registry import reset_action

        state = self.port_states.get(port_num)
        if not state:
            return
        state.result_reason = reason
        state.reset_instruction = None
        if reason == RESULT_LOGIN_FAILED:
            state.reset_instruction = reset_action(
                state.device_type, state.device_model
            )
            self.record_event(
                port_num, "login_failed", "Login failed",
                detail=state.reset_instruction,
            )

    def set_expecting_reboot(self, port_num: int, expecting: bool) -> None:
        """Set whether a port is expecting a planned reboot (firmware update).

        When True, link-down events during provisioning are ignored.
        When False, link-down events during provisioning cancel the task.
        """
        if port_num in self.port_states:
            self.port_states[port_num].expecting_reboot = expecting
            logger.debug(f"Port {port_num} expecting_reboot={expecting}")

    def _clear_port_state_on_disconnect(self, port_num: int) -> None:
        """Reset transient port/device state after a disconnect."""
        import time
        state = self.port_states.get(port_num)
        if not state:
            return

        # Preserve provisioning result during the grace period.
        # Devices that change their management network after config apply
        # (config_after_all_firmware) will drop link, but the provisioning
        # result should survive so the UI keeps showing "complete".
        in_grace = (
            state.provisioning_ended is not None and
            time.time() - state.provisioning_ended < self.PROVISIONING_GRACE_PERIOD
        )

        state.provisioning = False
        state.provisioning_task = None
        state.expecting_reboot = False
        if state.link_down_grace_task and not state.link_down_grace_task.done():
            state.link_down_grace_task.cancel()
        state.link_down_grace_task = None
        if state.link_up or state.device_detected:
            self.record_event(port_num, "link_down", "Link down", detail=state.device_type)
        state.link_up = False
        state.device_detected = False
        state.device_type = None
        state.boot_wait_started = None
        state.mode_job = None
        state.business_switch_job = None
        state.device_ip = None
        state.device_mac = None
        state.device_serial = None
        state.device_model = None
        state.firmware_version = None
        state.ping_failures = 0
        state.link_speed = None
        state.waiting_for_boot = False
        state.boot_wait_until = None
        state.boot_ping_responded = False

        if not in_grace:
            state.last_result = None
            state.last_error = None
            state.needs_credentials = False
            state.provision_attempted = False
            state.last_bootp_fired_at = None
            state.last_bootp_fired_mac = None
            state.provisioning_ended = None
            self.reset_checklist(port_num)
            self.clear_device_mode(port_num)

    def _reset_run_state_if_replaced(
        self,
        port_num: int,
        observed_mac: Optional[str],
    ) -> bool:
        """Clear preserved run state when a different device is observed.

        Successful provisioning keeps its result and checklist visible during
        ``PROVISIONING_GRACE_PERIOD`` so planned reboots do not make COMPLETE
        disappear. Bench operators can replace equipment faster than that
        grace period. Once a trusted detection path observes a MAC different
        from ``last_provisioned_mac``, the old visible and idempotency state
        belongs to another physical unit and must not suppress the replacement.

        Keep the successful-run timestamp and MAC as historical cooldown
        identity. Existing cooldown checks can then bypass that cooldown only
        for this demonstrably different device.
        """
        state = self.port_states.get(port_num)
        if not state or not observed_mac or not state.last_provisioned_mac:
            return False

        previous_mac = state.last_provisioned_mac.strip().lower()
        current_mac = observed_mac.strip().lower()
        if not previous_mac or not current_mac or previous_mac == current_mac:
            return False

        # The replacement may still differ from the last *successful* MAC
        # while its own run is active or has failed. Once device_mac already
        # identifies the observed unit, this is a repeat observation, not a
        # second replacement. Preserve its attempt/result gates so a BOOTP
        # device cannot loop destructive retries.
        active_mac = (state.device_mac or "").strip().lower()
        if active_mac and active_mac == current_mac:
            return False

        logger.info(
            f"Port {port_num} observed replacement MAC {observed_mac}; "
            "clearing preserved result from the previous device"
        )
        state.last_result = None
        state.last_error = None
        state.provision_attempted = False
        state.provisioning_ended = None
        state.last_bootp_fired_at = None
        state.last_bootp_fired_mac = None
        state.device_model = None
        state.firmware_version = None
        state.device_serial = None
        self.reset_checklist(port_num)
        self.clear_device_mode(port_num)
        return True

    def update_port_device_info(
        self,
        port_num: int,
        mac: Optional[str] = None,
        serial: Optional[str] = None,
        model: Optional[str] = None,
        firmware_version: Optional[str] = None,
    ) -> None:
        """Update device info for a port (called by handlers after login).

        Args:
            port_num: Port number
            mac: Device MAC address
            serial: Device serial number
            model: Device model
            firmware_version: Device firmware version
        """
        if port_num in self.port_states:
            state = self.port_states[port_num]
            job = state.business_switch_job
            if job and (
                (mac and job.get("mac") and job["mac"].lower() != mac.lower())
                or (serial and job.get("serial") and job["serial"] != serial)
            ):
                state.business_switch_job = None
            elif job:
                job["mac"] = job.get("mac") or mac
                job["serial"] = job.get("serial") or serial
            if mac:
                state.device_mac = mac
                state.checklist.mac_address = mac
            if serial:
                state.device_serial = serial
                state.checklist.serial_number = serial
            if model:
                state.device_model = model
            if firmware_version:
                state.firmware_version = firmware_version

    # ------------------------------------------------------------------
    # Event log
    # ------------------------------------------------------------------

    def _events_file(self, port_num: int) -> Optional[Path]:
        if self.events_path is None:
            return None
        return self.events_path / ("port%d.jsonl" % port_num)

    def _ensure_events_loaded(self) -> None:
        """Load persisted events once, lazily, so tests and boot stay cheap."""
        if self._events_loaded:
            return
        self._events_loaded = True
        if self.events_path is None:
            return
        for port_num, state in self.port_states.items():
            path = self._events_file(port_num)
            if path is None or not path.is_file():
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                continue
            for line in lines[-state.events.maxlen:]:
                try:
                    data = json.loads(line)
                    event = PortEvent(**{k: data.get(k) for k in ("seq", "ts", "kind", "label", "key", "status", "detail", "run_id")})
                except (ValueError, TypeError):
                    continue
                state.events.append(event)
                state.event_seq = max(state.event_seq, int(event.seq or 0))

    def _persist_event(self, port_num: int, event: PortEvent) -> None:
        path = self._events_file(port_num)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event.to_dict()) + "\n")
            # Rewrite when the file grows past twice the ring size.
            if path.stat().st_size > 400 * 240:
                state = self.port_states.get(port_num)
                if state is not None:
                    path.write_text(
                        "".join(json.dumps(e.to_dict()) + "\n" for e in state.events),
                        encoding="utf-8",
                    )
        except OSError as exc:
            logger.debug("Could not persist port %s event: %s", port_num, exc)

    def record_event(
        self,
        port_num: int,
        kind: str,
        label: str = "",
        key: Optional[str] = None,
        status: Optional[Union[bool, str]] = None,
        detail: Optional[str] = None,
        run_id: Optional[str] = None,
        broadcast: bool = True,
    ) -> Optional[PortEvent]:
        """Append one timeline entry. ``detail`` must never carry a secret."""
        state = self.port_states.get(port_num)
        if state is None:
            return None
        self._ensure_events_loaded()
        state.event_seq += 1
        if detail is not None:
            detail = str(detail)
            if len(detail) > 160:
                detail = detail[:157] + "..."
        event = PortEvent(
            seq=state.event_seq,
            ts=time.time(),
            kind=kind,
            label=label or kind.replace("_", " ").title(),
            key=key,
            status=status,
            detail=detail,
            run_id=run_id if run_id is not None else state.run_id,
        )
        state.events.append(event)
        self._persist_event(port_num, event)
        if broadcast:
            try:
                from provisioner.web.websocket import notify_port_event
                loop = asyncio.get_running_loop()
                loop.create_task(notify_port_event(port_num, event.to_dict()))
            except RuntimeError:
                pass
            except Exception as exc:  # pragma: no cover - broadcast is best effort
                logger.debug("Failed to broadcast port event: %s", exc)
        return event

    def get_events(self, port_num: int, since: int = 0, limit: int = 200) -> Dict[str, Any]:
        """Return events after ``since`` (by seq), oldest first."""
        state = self.port_states.get(port_num)
        if state is None:
            return {"port_number": port_num, "latest_seq": 0, "events": []}
        self._ensure_events_loaded()
        events = [e.to_dict() for e in state.events if e.seq > since]
        return {
            "port_number": port_num,
            "latest_seq": state.event_seq,
            "events": events[-max(1, limit):],
        }

    # ------------------------------------------------------------------
    # Mode job (post-provision mode change progress)
    # ------------------------------------------------------------------

    def begin_mode_job(self, port_num: int, mode: str, steps: List[Dict[str, str]]) -> Optional[str]:
        state = self.port_states.get(port_num)
        if state is None:
            return None
        job_id = "%d-%d" % (port_num, int(time.time()))
        state.mode_job = {
            "id": job_id,
            "mode": mode,
            "started": time.time(),
            "steps": [dict(step) for step in steps],
            "status": {},
        }
        self.record_event(port_num, "mode_change_requested", "Mode change requested", detail=mode, run_id=job_id)
        return job_id

    def update_mode_job(self, port_num: int, key: str, status: Union[bool, str], detail: Optional[str] = None) -> None:
        state = self.port_states.get(port_num)
        if state is None or not state.mode_job:
            return
        state.mode_job["status"][key] = status
        label = next((s["label"] for s in state.mode_job["steps"] if s.get("key") == key), key)
        kind = "step_started" if status == "loading" else "step_finished"
        self.record_event(port_num, kind, label, key=key, status=status, detail=detail, run_id=state.mode_job["id"])

    def finish_mode_job(self, port_num: int, success: bool, error: Optional[str] = None) -> None:
        state = self.port_states.get(port_num)
        if state is None or not state.mode_job:
            return
        job_id = state.mode_job["id"]
        mode = state.mode_job.get("mode")
        state.mode_job = None
        self.record_event(
            port_num,
            "mode_change_applied" if success else "mode_change_failed",
            "Mode change applied" if success else "Mode change failed",
            status="success" if success else "failed",
            detail=mode if success else (error or mode),
            run_id=job_id,
        )

    def update_checklist(
        self,
        port_num: int,
        step: str,
        status: Optional[Union[bool, str]],
        detail: Optional[str] = None,
    ) -> None:
        """Update a specific checklist step for a port.

        Args:
            port_num: Port number
            step: Step name (login, model_confirmed, config_upload, firmware_upload, firmware_update, reboot, verify)
            status: True for success, False for failure, "skipped" for skipped, or model name for model_confirmed
        """
        if port_num in self.port_states:
            state = self.port_states[port_num]
            if status is not None:
                state.step_status[step] = status
            if detail:
                state.step_details[step] = detail
            if status is not None:
                label = next(
                    (item["label"] for item in state.step_plan if item.get("key") == step),
                    step.replace("_", " ").title(),
                )
                self.record_event(
                    port_num,
                    "step_started" if status == "loading" else "step_finished",
                    label,
                    key=step,
                    status=status,
                    detail=detail if status != "loading" else None,
                )
            if hasattr(state.checklist, step):
                if step == "firmware_banks" and isinstance(status, str):
                    if not state.checklist.firmware_banks_initial:
                        state.checklist.firmware_banks_initial = status
                setattr(state.checklist, step, status)
                logger.debug(f"Port {port_num} checklist: {step} = {status}")

    def set_step_plan(self, port_num: int, steps: List[Dict[str, str]]) -> None:
        """Set the ordered validation plan for the current port run.

        Each entry has a stable ``key`` and a user-facing ``label``. Unknown
        keys are intentional: vendor-specific flows can publish their checks
        without adding another fixed field to :class:`ProvisioningChecklist`.
        """
        if port_num not in self.port_states:
            return

        normalized = []
        seen = set()
        for item in steps:
            if not isinstance(item, dict):
                continue
            key = str(item.get("key", "")).strip()
            if not key or key in seen:
                continue
            label = str(item.get("label", key.replace("_", " ").title())).strip()
            normalized.append({"key": key, "label": label or key})
            seen.add(key)
        self.port_states[port_num].step_plan = normalized
        state = self.port_states[port_num]
        if not state.run_id:
            state.run_id = "%d-%d" % (port_num, int(time.time()))
        self.record_event(
            port_num,
            "plan",
            "Validation plan",
            detail=", ".join(item["label"] for item in normalized),
        )

    def reset_checklist(self, port_num: int) -> None:
        """Reset the checklist for a port (for new device or re-provisioning).

        Args:
            port_num: Port number
        """
        if port_num in self.port_states:
            state = self.port_states[port_num]
            state.checklist.reset()
            state.step_plan.clear()
            state.step_status.clear()
            state.step_details.clear()
            logger.debug(f"Port {port_num} checklist reset")

    def get_link_events_since(
        self,
        port_num: int,
        since_ts: float,
    ) -> List[Tuple[float, bool, Optional[str]]]:
        """Return the list of (timestamp, link_up, speed) events recorded on
        the given port at or after `since_ts`.

        Used by the Evolution Digital handler to analyse flap patterns during
        a bench-qualification watch window. The buffer is bounded per-port,
        so long windows may miss the earliest events — callers should use
        windows <= a few minutes.
        """
        state = self.port_states.get(port_num)
        if not state:
            return []
        return [evt for evt in state.link_events if evt[0] >= since_ts]

    def get_port_status(self) -> Dict[int, Dict]:
        """Get status of all ports."""
        import time
        current_time = time.time()
        return {
            port_num: self._serialize_port_state(state, current_time)
            for port_num, state in self.port_states.items()
        }

    def _serialize_port_state(
        self,
        state: PortState,
        current_time: float,
    ) -> Dict[str, Any]:
        """Serialize one port, including its server-owned workflow contract."""
        from .workflow_actions import presentation_for_port, workflow_for_port

        self._ensure_events_loaded()
        state.reprovision_wait = self._reprovision_wait(state, current_time)
        workflow = workflow_for_port(state, self.mode_config_enabled)
        from .handler_manager import HandlerManager

        handler_class = (
            HandlerManager.handler_class_for(state.device_type)
            if state.device_type else None
        )
        needs_site_job = (
            bool(getattr(handler_class, "needs_site_job", False))
            if handler_class else False
        )
        site_job = state.business_switch_job if needs_site_job else None
        return {
            "vlan_id": state.vlan_id,
            "link_up": state.link_up,
            "device_detected": state.device_detected,
            "device_type": state.device_type,
            "device_ip": state.device_ip,
            "device_mac": state.device_mac,
            "device_serial": state.device_serial,
            "device_model": state.device_model,
            "firmware_version": state.firmware_version,
            "provisioning": state.provisioning,
            "clean_netinstall_blocked": state.clean_netinstall_blocked,
            "netinstall_class": state.netinstall_class if state.netinstall_expires_at and state.netinstall_expires_at > current_time else None,
            "netinstall_version": state.netinstall_version if state.netinstall_expires_at and state.netinstall_expires_at > current_time else None,
            "netinstall_expires_at": state.netinstall_expires_at if state.netinstall_expires_at and state.netinstall_expires_at > current_time else None,
            "link_speed": state.link_speed,
            "waiting_for_boot": state.waiting_for_boot,
            "boot_wait_remaining": (
                max(0, int(state.boot_wait_until - current_time))
                if state.boot_wait_until else None
            ),
            "last_result": state.last_result,
            "last_error": state.last_error,
            "needs_credentials": state.needs_credentials,
            "result_reason": state.result_reason,
            "reset_instruction": state.reset_instruction,
            "checklist": state.checklist.to_dict(),
            "step_plan": state.step_plan,
            "step_status": state.step_status,
            "step_details": state.step_details,
            "device_mode": state.device_mode,
            "mode_config": state.mode_config,
            "ptp_link_id": state.ptp_link_id,
            "workflow": workflow,
            "presentation": presentation_for_port(
                state, self.mode_config_enabled, now=current_time, workflow=workflow
            ),
            "event_seq": state.event_seq,
            "run_id": state.run_id,
            "mode_job": state.mode_job,
            "needs_site_job": needs_site_job and site_job is None,
            "business_switch_job": site_job,
            "reprovision_wait": state.reprovision_wait,
        }

    def _reprovision_wait(self, state: PortState, current_time: float) -> int:
        """Seconds until auto-provisioning may run again for the same unit."""
        if not state.last_provisioned_at or state.provisioning or state.last_result:
            return 0
        if state.result_reason == RESULT_LOGIN_FAILED:
            return 0
        if state.device_mac and state.last_provisioned_mac and state.device_mac != state.last_provisioned_mac:
            return 0
        remaining = self.REPROVISION_COOLDOWN - (current_time - state.last_provisioned_at)
        return int(remaining) if remaining > 0 else 0

    def _get_single_port_status(self, port_num: int) -> Dict:
        """Get status of a single port for WebSocket notifications."""
        import time
        current_time = time.time()
        state = self.port_states.get(port_num)
        if not state:
            return {}
        return self._serialize_port_state(state, current_time)

    def _map_switch_port_to_port_num(self, switch_port: str) -> Optional[int]:
        """Map MikroTik switch port name to our port number.

        MikroTik uses names like 'ether1', 'ether2', etc.
        We map ether1 -> port 1, ether2 -> port 2, etc.
        """
        if switch_port.startswith("ether"):
            try:
                return int(switch_port[5:])
            except ValueError:
                pass
        # Also support "port1", "port2" format
        if switch_port.startswith("port"):
            try:
                return int(switch_port[4:])
            except ValueError:
                pass
        return None

    async def handle_switch_port_event(
        self,
        switch_port: str,
        link_up: bool,
        speed: Optional[str] = None,
    ) -> bool:
        """Handle a port status event from the MikroTik switch.

        Called via webhook when the switch detects link changes.
        This is faster than polling and allows immediate device detection.

        Args:
            switch_port: MikroTik port name (e.g., 'ether1', 'ether2')
            link_up: Whether the port has link
            speed: Optional link speed info

        Returns:
            True if the event was handled, False if port not found
        """
        port_num = self._map_switch_port_to_port_num(switch_port)
        if port_num is None or port_num not in self.port_states:
            logger.warning(f"Unknown switch port in event: {switch_port}")
            return False

        state = self.port_states[port_num]
        speed_info = f" at {speed}" if speed else ""
        logger.info(f"Switch event: port {port_num} ({switch_port}) link {'up' if link_up else 'down'}{speed_info}")

        import time

        # Record the raw event in the per-port flap buffer before any state
        # mutation. Used by the Evolution Digital passive qualifier.
        state.link_events.append((time.time(), link_up, speed))

        if link_up:
            # Link came up - mark link up and start boot wait
            state.link_up = True
            state.ping_failures = 0
            state.link_speed = speed

            # If provisioning is active and a link-down grace timer is
            # running, the link came back — cancel the pending cancel.
            if state.provisioning and state.link_down_grace_task and not state.link_down_grace_task.done():
                state.link_down_grace_task.cancel()
                state.link_down_grace_task = None
                logger.info(f"Port {port_num} link restored during provisioning — cancelled pending cancel")

            # Only start boot wait if not currently provisioning, no device detected, and not already waiting
            if not state.provisioning and not state.device_detected and not state.waiting_for_boot:
                # The disconnect that landed us here may have run inside the
                # post-provision grace window, which preserves last_result and
                # checklist so the UI keeps the COMPLETE badge across a brief
                # device flap. If grace has since expired, this link-up almost
                # certainly belongs to a different device (or the same one
                # after a real outage), so clear the preserved badge to avoid
                # showing a stale "complete" for whoever just plugged in.
                if state.last_result is not None and (
                    state.provisioning_ended is None
                    or time.time() - state.provisioning_ended >= self.PROVISIONING_GRACE_PERIOD
                ):
                    logger.info(
                        f"Port {port_num} link up after grace expired — clearing stale last_result"
                    )
                    state.last_result = None
                    state.last_error = None
                    state.needs_credentials = False
                    state.provision_attempted = False
                    state.provisioning_ended = None
                    self.reset_checklist(port_num)
                    self.clear_device_mode(port_num)

                # Start boot wait timer - will ping until device responds, then wait for web init
                state.waiting_for_boot = True
                state.boot_ping_responded = False
                state.boot_wait_until = time.time() + self.BOOT_WAIT_MAX_SECONDS
                state.boot_wait_started = time.time()
                self.record_event(port_num, "link_up", "Link up", detail=speed or None)
                logger.info(f"Port {port_num} link up, waiting for device to boot (max {self.BOOT_WAIT_MAX_SECONDS}s)")
            elif state.waiting_for_boot:
                logger.debug(f"Port {port_num} link flap during boot wait, ignoring")

        else:
            # Link went down - clear state unless we're in an expected reboot window.
            if state.provisioning:
                if state.expecting_reboot:
                    logger.debug(f"Ignoring link down on port {port_num} during expected reboot")
                else:
                    # Brief link flaps are common on some devices (e.g. Tarana
                    # during firmware upload).  Instead of cancelling immediately,
                    # wait a few seconds to see if the link comes back.
                    state.link_up = False
                    if state.link_down_grace_task and not state.link_down_grace_task.done():
                        logger.debug(f"Port {port_num} link flap during grace period, ignoring")
                    else:
                        logger.info(f"Link down on port {port_num} during provisioning — "
                                    f"waiting 10s grace period before cancelling")
                        state.link_down_grace_task = asyncio.ensure_future(
                            self._delayed_provision_cancel(port_num)
                        )
            elif state.waiting_for_boot:
                # During boot wait, brief link-down events are expected during
                # ethernet autonegotiation (speed renegotiation).  Don't nuke
                # state — just mark link as down.  If the link stays down, the
                # boot_wait timer will expire and clear state at that point.
                state.link_up = False
                logger.debug(f"Port {port_num} link down during boot wait, treating as negotiation flap")
            else:
                self._clear_port_state_on_disconnect(port_num)
                logger.info(f"Port {port_num} device disconnected (link down)")

        # Immediately broadcast port update via WebSocket
        try:
            from provisioner.web.websocket import notify_port_change
            port_status = self._get_single_port_status(port_num)
            asyncio.create_task(notify_port_change(port_num, port_status))
        except Exception as e:
            logger.debug(f"Failed to broadcast port update: {e}")

        return True

    # ------------------------------------------------------------------
    # Link-down grace period for provisioning
    # ------------------------------------------------------------------

    LINK_DOWN_GRACE_SECONDS = 10  # How long to tolerate link loss during provisioning

    async def _delayed_provision_cancel(self, port_num: int) -> None:
        """Cancel provisioning after a grace period if link stays down."""
        try:
            await asyncio.sleep(self.LINK_DOWN_GRACE_SECONDS)
        except asyncio.CancelledError:
            # Link came back up — don't cancel provisioning
            return

        state = self.port_states.get(port_num)
        if not state or not state.provisioning:
            return
        if state.link_up:
            # Link recovered while we were sleeping (race)
            return

        logger.warning(f"Port {port_num} link still down after {self.LINK_DOWN_GRACE_SECONDS}s grace period "
                       f"— cancelling provisioning")
        if state.provisioning_task and not state.provisioning_task.done():
            state.provisioning_task.cancel()
        self._clear_port_state_on_disconnect(port_num)
        logger.info(f"Port {port_num} fully reset after sustained link loss")

    # ------------------------------------------------------------------
    # Device mode & PTP link tracking
    # ------------------------------------------------------------------

    # In-memory PTP link registry.
    # Maps link_id (e.g. "tw05-tw12") -> (data_dict, timestamp)
    # data_dict contains side ports, device identities, and link towers.
    _ptp_links: Dict[str, Tuple[Dict[str, Any], float]] = {}
    PTP_LINK_TTL_HOURS = 24  # Cleanup links older than this

    def set_device_mode(
        self,
        port_num: int,
        mode: str,
        mode_config: Dict[str, Any],
        ptp_link_id: Optional[str] = None,
    ) -> None:
        """Set the device mode for a port after mode config is applied.

        Args:
            port_num: Port number.
            mode: One of "ap", "ptp-a", "ptp-b".
            mode_config: Naming parameters used (tower, direction, etc.).
            ptp_link_id: Canonical PTP link ID (required for PTP modes).
        """
        state = self.port_states.get(port_num)
        if not state:
            return

        if ptp_link_id and mode in ("ptp-a", "ptp-b"):
            side_prefix = "side_a" if mode == "ptp-a" else "side_b"
            with self._ptp_reservation_lock:
                existing = self._ptp_links.get(ptp_link_id)
                if existing and existing[0].get(side_prefix + "_port") not in (
                    None,
                    port_num,
                ):
                    raise ValueError(
                        f"PTP {mode} is already assigned to port "
                        f"{existing[0].get(side_prefix + '_port')}"
                    )

        state.device_mode = mode
        state.mode_config = mode_config
        state.ptp_link_id = ptp_link_id
        state.mode_selection_required = False

        # Update PTP link registry with timestamp
        if ptp_link_id and mode in ("ptp-a", "ptp-b"):
            with self._ptp_reservation_lock:
                existing = self._ptp_links.get(ptp_link_id)
                if existing:
                    link_data, _ = existing
                else:
                    link_data = {
                        "side_a_port": None,
                        "side_b_port": None,
                        "device_type": state.device_type,
                        "my_tower": mode_config.get("my_tower"),
                        "remote_tower": mode_config.get("remote_tower"),
                    }
                side_prefix = "side_a" if mode == "ptp-a" else "side_b"
                registered_port = link_data.get(side_prefix + "_port")
                if registered_port not in (None, port_num):
                    raise ValueError(
                        f"PTP {mode} is already assigned to port {registered_port}"
                    )
                link_data[side_prefix + "_port"] = port_num
                link_data[side_prefix + "_device_type"] = state.device_type
                link_data[side_prefix + "_device_model"] = state.device_model
                try:
                    from .vendor_registry import config_family_for_model

                    family = config_family_for_model(
                        state.device_type or "", state.device_model
                    )
                    link_data[side_prefix + "_family"] = (
                        family.directory if family is not None else None
                    )
                except (ImportError, ValueError):
                    link_data[side_prefix + "_family"] = None
                # Preserve the original summary fields for existing UI clients.
                link_data.setdefault("device_type", state.device_type)
                link_data.setdefault("device_model", state.device_model)
                self._ptp_links[ptp_link_id] = (link_data, time.time())
                reservation = self._ptp_reservations.get(ptp_link_id)
                if reservation:
                    reservation.pop("a" if mode == "ptp-a" else "b", None)
                    if not reservation:
                        self._ptp_reservations.pop(ptp_link_id, None)

        logger.info(f"Port {port_num} mode set to {mode}"
                     + (f" (link {ptp_link_id})" if ptp_link_id else ""))

    def clear_device_mode(self, port_num: int) -> None:
        """Clear mode info for a port (called on disconnect)."""
        state = self.port_states.get(port_num)
        if not state:
            return

        # Clean up PTP link registry
        if state.ptp_link_id and state.ptp_link_id in self._ptp_links:
            link_data, ts = self._ptp_links[state.ptp_link_id]
            if link_data.get("side_a_port") == port_num:
                link_data["side_a_port"] = None
            if link_data.get("side_b_port") == port_num:
                link_data["side_b_port"] = None
            # Remove link entry if both sides are gone
            if link_data.get("side_a_port") is None and link_data.get("side_b_port") is None:
                del self._ptp_links[state.ptp_link_id]
            else:
                # Update timestamp
                self._ptp_links[state.ptp_link_id] = (link_data, time.time())

        with self._ptp_reservation_lock:
            for link_id, reservation in list(self._ptp_reservations.items()):
                for side, reserved in list(reservation.items()):
                    if (reserved or {}).get("port") == port_num:
                        reservation.pop(side, None)
                if not reservation:
                    self._ptp_reservations.pop(link_id, None)

        state.device_mode = None
        state.mode_config = None
        state.ptp_link_id = None
        state.mode_selection_required = False

    def get_ptp_link(self, link_id: str) -> Optional[Dict[str, Any]]:
        """Get PTP link info by link ID."""
        entry = self._ptp_links.get(link_id)
        return entry[0] if entry else None

    def get_ptp_links(self) -> Dict[str, Dict[str, Any]]:
        """Get all active PTP links (without timestamps)."""
        return {k: v[0] for k, v in self._ptp_links.items()}

    def get_ptp_peer(
        self, link_id: str, port_num: int
    ) -> Optional[Dict[str, Any]]:
        """Return the other device on a tracked PTP link, if present."""
        with self._ptp_reservation_lock:
            entry = self._ptp_links.get(link_id)
            link_data = entry[0] if entry else {}
            reservations = self._ptp_reservations.get(link_id, {})

            def side_port(side: str) -> Optional[int]:
                registered = link_data.get("side_{}_port".format(side))
                if registered is not None:
                    return registered
                reservation = reservations.get(side) or {}
                return reservation.get("port")

            side_a_port = side_port("a")
            side_b_port = side_port("b")
            if side_a_port == port_num:
                peer_side = "b"
            elif side_b_port == port_num:
                peer_side = "a"
            elif side_a_port is not None:
                peer_side = "a"
            else:
                return None

            peer_port = side_b_port if peer_side == "b" else side_a_port
            if peer_port is None or peer_port == port_num:
                return None
            peer_reservation = reservations.get(peer_side) or {}
            return {
                "port": peer_port,
                "device_type": link_data.get(
                    "side_{}_device_type".format(peer_side),
                    peer_reservation.get("device_type", link_data.get("device_type")),
                ),
                "device_model": link_data.get(
                    "side_{}_device_model".format(peer_side),
                    peer_reservation.get("device_model", link_data.get("device_model")),
                ),
                "family": link_data.get(
                    "side_{}_family".format(peer_side),
                    peer_reservation.get("family"),
                ),
            }

    def get_available_ptp_side(
        self, my_tower: int, remote_tower: int, port_num: Optional[int] = None
    ) -> str:
        """Determine which PTP side to assign (auto A or B).

        Returns "a" if no existing link, or "a" side is unoccupied.
        Returns "b" if side A is already taken for this link.
        """
        from .mode_config import make_ptp_link_id
        link_id = make_ptp_link_id(my_tower, remote_tower)
        with self._ptp_reservation_lock:
            # The link registry is in-memory and may be rebuilt later than
            # the per-port state. Prefer the port's recorded side when
            # available so a corrective reapply cannot silently swap Main
            # and SM.
            if port_num is not None:
                state = self.port_states.get(port_num)
                if (
                    state
                    and state.ptp_link_id == link_id
                    and state.device_mode in ("ptp-a", "ptp-b")
                ):
                    return state.device_mode[-1]

            entry = self._ptp_links.get(link_id)
            if entry is None:
                entry_data = {"side_a_port": None, "side_b_port": None}
            else:
                entry_data = entry[0]
            if port_num is not None:
                if entry_data.get("side_a_port") == port_num:
                    return "a"
                if entry_data.get("side_b_port") == port_num:
                    return "b"
            reservation = self._ptp_reservations.get(link_id, {})
            reserved_a = (reservation.get("a") or {}).get("port")
            reserved_b = (reservation.get("b") or {}).get("port")
            if (
                entry_data.get("side_a_port") in (None, port_num)
                and reserved_a in (None, port_num)
            ):
                return "a"
            if (
                entry_data.get("side_b_port") in (None, port_num)
                and reserved_b in (None, port_num)
            ):
                return "b"
            return "b"

    def reserve_ptp_side(
        self,
        my_tower: int,
        remote_tower: int,
        port_num: int,
        requested_side: Optional[str] = None,
        device_type: Optional[str] = None,
        device_model: Optional[str] = None,
    ) -> str:
        """Reserve one PTP side before the asynchronous mode task starts."""
        from .mode_config import make_ptp_link_id

        link_id = make_ptp_link_id(my_tower, remote_tower)
        requested = requested_side.lower() if requested_side else None
        if requested is not None and requested not in ("a", "b"):
            raise ValueError("PTP side must be 'a' or 'b'")

        with self._ptp_reservation_lock:
            for reservation in self._ptp_reservations.values():
                if any(
                    (reserved or {}).get("port") == port_num
                    for reserved in reservation.values()
                ):
                    raise ValueError(
                        f"Port {port_num} already has a PTP configuration in progress"
                    )

            entry = self._ptp_links.get(link_id)
            link_data = entry[0] if entry else {}
            reservation = self._ptp_reservations.setdefault(link_id, {})
            candidates = (requested,) if requested else ("a", "b")
            for side in candidates:
                side_key = "side_{}_port".format(side)
                registered_port = link_data.get(side_key)
                if registered_port not in (None, port_num):
                    continue
                reserved_entry = reservation.get(side)
                reserved_port = (reserved_entry or {}).get("port")
                if reserved_port not in (None, port_num):
                    continue
                family = None
                try:
                    from .vendor_registry import config_family_for_model

                    resolved = config_family_for_model(device_type or "", device_model)
                    family = resolved.directory if resolved is not None else None
                except (ImportError, ValueError):
                    pass
                reservation[side] = {
                    "port": port_num,
                    "device_type": device_type,
                    "device_model": device_model,
                    "family": family,
                }
                return side

        raise ValueError("Both PTP sides are already assigned for this link")

    def get_reserved_ptp_side(self, link_id: str, port_num: int) -> Optional[str]:
        """Return the side reserved for a port's pending PTP task."""
        with self._ptp_reservation_lock:
            reservation = self._ptp_reservations.get(link_id, {})
            for side, reserved in reservation.items():
                if (reserved or {}).get("port") == port_num:
                    return side
        return None

    def release_ptp_side(self, link_id: str, port_num: int, side: str) -> None:
        """Release a PTP reservation when the mode task cannot complete."""
        with self._ptp_reservation_lock:
            reservation = self._ptp_reservations.get(link_id)
            if not reservation or (reservation.get(side) or {}).get("port") != port_num:
                return
            reservation.pop(side, None)
            if not reservation:
                self._ptp_reservations.pop(link_id, None)

    def cleanup_stale_ptp_links(self, max_age_hours: Optional[int] = None) -> int:
        """Remove PTP link entries older than max_age_hours.

        Args:
            max_age_hours: Maximum age in hours (default: PTP_LINK_TTL_HOURS)

        Returns:
            Number of stale entries removed.
        """
        if max_age_hours is None:
            max_age_hours = self.PTP_LINK_TTL_HOURS
        cutoff = time.time() - (max_age_hours * 3600)
        stale = [k for k, (_, ts) in self._ptp_links.items() if ts < cutoff]
        for k in stale:
            del self._ptp_links[k]
        if stale:
            logger.info(f"Cleaned up {len(stale)} stale PTP link entries")
        return len(stale)

    def get_switch_port_mapping(self) -> Dict[str, int]:
        """Get mapping of MikroTik port names to our port numbers.

        Used by the switch config script.
        """
        return {
            f"ether{port_num}": port_num
            for port_num in self.ports.keys()
        }


# Global port manager instance
_port_manager: Optional[PortManager] = None


def get_port_manager() -> PortManager:
    """Get the global port manager instance."""
    if _port_manager is None:
        raise RuntimeError("Port manager not initialized")
    return _port_manager


def init_port_manager(
    base_interface: str = "eth0",
    vlan_start: int = 1991,
    num_ports: int = 6,
    local_ip_base: str = "169.254.1.2",
    management: Optional[ManagementConfig] = None,
    setup_vlans: bool = True,
    simple_subnet: Optional[str] = None,
    mode_config_enabled: bool = False,
    events_path: Optional[str] = None,
    disabled_ports: Optional[List[int]] = None,
) -> PortManager:
    """Initialize the global port manager.

    Args:
        base_interface: Base ethernet interface (e.g., "eth0")
        vlan_start: Starting VLAN ID for ports
        num_ports: Number of provisioning ports
        local_ip_base: Local IP address for OrangePi on each VLAN
        management: Management network config for switch webhook communication
        setup_vlans: False for single-port (no-switch) deployments
        simple_subnet: When setup_vlans is False, a CIDR to ARP-sweep for
            DHCP-addressed devices outside the vendor link-local list.
        mode_config_enabled: Expose handler-supported AP/PTP actions.
        disabled_ports: Port numbers the provisioner leaves alone.
    """
    global _port_manager
    pm = PortManager(
        base_interface=base_interface,
        vlan_start=vlan_start,
        num_ports=num_ports,
        local_ip_base=local_ip_base,
        management=management,
        setup_vlans=setup_vlans,
        events_path=events_path,
        mode_config_enabled=mode_config_enabled,
        disabled_ports=disabled_ports,
    )
    if not setup_vlans and simple_subnet:
        pm._simple_subnet = simple_subnet
    _port_manager = pm
    return _port_manager
