#!/usr/bin/env python3
"""
Network Device Auto-Provisioner

Main entry point and orchestrator for automatic network device provisioning.
"""

import argparse
import asyncio
import json
import logging
import logging.handlers
import signal
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Tuple

from rich.console import Console
from rich.logging import RichHandler

from .config import load_config, set_config, Config, switch_management_credentials
from .db import init_db, close_db, ProvisioningRecord, ProvisioningStatus
from .fingerprint import identify_device, DeviceType
from .firmware import FirmwareManager
from .config_store import init_store, get_store
from .config_resolver import ConfigResolver, JobContext, effective_role
from .mode_config import init_mode_config_manager
from .gpio import init_gpio, cleanup_gpio, get_gpio
from .handler_manager import HandlerManager
from .notifier import init_notifier, get_notifier
from .firmware_checker import init_firmware_checker, get_firmware_checker
from .port_manager import PortManager, init_port_manager, DeviceLinkLocalIP, ManagementConfig
from .workflow_actions import result_reason_for
from . import telemetry

logger = logging.getLogger(__name__)
console = Console()


# Kept as a module attribute for existing callers and tests.
_switch_management_credentials = switch_management_credentials


class Provisioner:
    """Main provisioning orchestrator.

    Two deployment modes — both run through PortManager:
    - VLAN mode (multi-port + managed switch): per-port VLAN subinterfaces,
      management VLAN for switch webhooks.
    - Simple mode (single port, no switch): the base interface is treated as
      port 1, no VLAN/management setup. Used by the no-switch ThinkPad SKU.
    """

    def __init__(self, config: Config):
        self.config = config
        self.port_manager: Optional[PortManager] = None
        self._run_errors: Dict[int, Optional[str]] = {}
        self.handler_manager: Optional[HandlerManager] = None
        self.firmware_manager: Optional[FirmwareManager] = None
        self.config_resolver: Optional[ConfigResolver] = None
        self._running = False
        self._provisioning_semaphore = asyncio.Semaphore(8)  # Max concurrent
        self._use_vlan_mode = config.network.mode == "vlan"

    async def setup(self) -> None:
        """Initialize all components."""
        logger.info("Initializing provisioner...")
        logger.info(f"Mode: {'VLAN (multi-port)' if self._use_vlan_mode else 'Simple (single port)'}")

        # Initialize database
        await init_db(self.config.logging.db)

        # Initialize GPIO
        if self.config.gpio.enabled:
            gpio = init_gpio(
                green_led=self.config.gpio.green_led,
                red_led=self.config.gpio.red_led,
                yellow_led=self.config.gpio.yellow_led,
                buzzer=self.config.gpio.buzzer,
                enabled=self.config.gpio.enabled,
            )
            await gpio.startup_pattern()
        else:
            gpio = None

        # Initialize notifier
        init_notifier(
            slack_webhook=self.config.notifications.slack_webhook,
            discord_webhook=self.config.notifications.discord_webhook,
            gpio_controller=gpio,
        )

        # Initialize local config/firmware store
        store = init_store(self.config.data.local_path)
        store.ensure_directories()

        # Initialize mode config manager (AP/PTP template loading)
        init_mode_config_manager(str(store.templates_path))

        # Initialize firmware manager
        self.firmware_manager = FirmwareManager(
            firmware_path=str(store.firmware_path),
            manifest_path=str(store.local_path / "manifest.yaml"),
        )

        # Always initialize firmware checker so it can be toggled via API
        self.firmware_checker = init_firmware_checker(
            config=self.config.firmware.checker.model_dump(),
            firmware_manager=self.firmware_manager,
            firmware_path=store.firmware_path,
            notifier=get_notifier(),
        )
        logger.info("Firmware checker initialized (enabled=%s)", self.config.firmware.checker.enabled)

        # Initialize handler manager with credentials. The per-vendor table
        # comes straight from config.credentials (Story 3 / #73) — adding or
        # removing a vendor is a VendorSpec registry change; nothing
        # to edit here.
        credentials = {
            device_type: creds.model_dump()
            for device_type, creds in self.config.credentials.items()
        }

        # Load alternate credentials from credentials.json
        alternate_credentials = {}
        creds_path = Path(self.config.data.local_path) / "credentials.json"
        if creds_path.exists():
            try:
                with open(creds_path) as f:
                    alternate_credentials = json.load(f)
                logger.info(f"Loaded alternate credentials for: {list(alternate_credentials.keys())}")
            except Exception as e:
                logger.warning(f"Failed to load alternate credentials: {e}")

        self.handler_manager = HandlerManager(credentials, alternate_credentials)

        # Config resolver — decides which ordered config layers (base
        # template + role overlays) apply to each provisioning job.
        self.config_resolver = ConfigResolver(store, self.handler_manager)

        # Both modes use PortManager. VLAN mode creates per-port VLAN
        # subinterfaces + a management VLAN; simple mode treats the base
        # interface as port 1 with no VLAN setup.
        mgmt_config = None
        if self._use_vlan_mode and hasattr(self.config.network, 'management'):
            mgmt = self.config.network.management
            switch_username, switch_password = _switch_management_credentials(
                self.config
            )
            mgmt_config = ManagementConfig(
                enabled=mgmt.enabled,
                ip=mgmt.ip,
                netmask=mgmt.netmask,
                switch_ip=getattr(mgmt, 'switch_ip', None) or getattr(mgmt, 'gateway', None),
                vlan=mgmt.vlan,
                switch_username=switch_username,
                switch_password=switch_password,
            )

        self.port_manager = init_port_manager(
            base_interface=self.config.network.interface,
            vlan_start=self.config.ports.vlan_start,
            num_ports=self.config.ports.num_ports,
            disabled_ports=self.config.ports.disabled,
            local_ip_base=self.config.ports.local_ip,
            management=mgmt_config,
            setup_vlans=self._use_vlan_mode,
            simple_subnet=(
                None if self._use_vlan_mode else self.config.simple_mode.subnet
            ),
            mode_config_enabled=self.config.features.mode_config,
            # Per-port timeline persisted under the data dir so the kiosk
            # keeps its history across reloads and Chromium respawns.
            events_path=str(Path(self.config.data.local_path) / "port_events"),
        )
        await self.port_manager.setup()
        self.port_manager.on_device_detected(self._on_port_device_detected)
        if self.config.features.netinstall_enabled:
            self.port_manager.on_device_in_bootp(self._on_port_device_in_bootp)

        # Initialize telemetry
        telemetry.init(self.config.analytics)

        logger.info("Provisioner initialized successfully")

    async def _periodic_cleanup(self) -> None:
        """Run cleanup every hour to prevent resource accumulation."""
        while self._running:
            await asyncio.sleep(3600)  # 1 hour
            try:
                cleaned = 0
                if self.port_manager:
                    cleaned += self.port_manager.cleanup_stale_ptp_links()
                if self.firmware_checker:
                    cleaned += self.firmware_checker._cleanup_old_updates()
                if cleaned:
                    logger.info(f"Periodic cleanup completed: {cleaned} stale entries removed")
            except Exception as e:
                logger.warning(f"Periodic cleanup error: {e}")

    async def _keep_display_awake_while_active(self) -> None:
        """Keep the kiosk screen awake while any port has an active device.

        Native X DPMS doesn't see port activity, so a silently-plugged
        device would let the screen blank. This loop polls port state
        and resets the X idle timer whenever any port reports link_up
        or device_detected. On-plug `display.wake()` callbacks already
        handle off -> on; this loop's job is to keep it on.
        """
        from .display import get_display

        POLL_INTERVAL = 60  # DPMS off fires at 300s, so 5x margin
        while self._running:
            await asyncio.sleep(POLL_INTERVAL)
            try:
                display = get_display()
                if display is None or not self.port_manager:
                    continue
                active = any(
                    state.link_up or state.device_detected
                    for state in self.port_manager.port_states.values()
                )
                if active:
                    await display.keep_awake()
            except Exception as e:
                logger.debug(f"Display keep-awake loop error: {e}")

    async def run(self) -> None:
        """Start the provisioner main loop."""
        self._running = True

        tasks = []

        tasks.append(asyncio.create_task(self.port_manager.start_monitoring()))
        await self.port_manager.start_bootp_listeners()
        tasks.append(asyncio.create_task(self._keep_display_awake_while_active()))

        if self._use_vlan_mode:
            tasks.append(asyncio.create_task(self.port_manager.start_switch_reconcile_loop()))
            logger.info(f"Provisioner running - monitoring {self.config.ports.num_ports} ports")
            console.print(f"[green]Provisioner active on {self.config.network.interface}[/green]")
            console.print(f"[dim]Mode: VLAN ({self.config.ports.num_ports} ports)[/dim]")
            console.print(f"[dim]VLANs: {self.config.ports.vlan_start}-{self.config.ports.vlan_start + self.config.ports.num_ports - 1}[/dim]")
        else:
            logger.info(f"Provisioner running - single port on {self.config.network.interface}")
            console.print(f"[green]Provisioner active on {self.config.network.interface}[/green]")
            console.print(f"[dim]Mode: Single port (no switch)[/dim]")

        # Start firmware checker if enabled in config
        if self.firmware_checker and self.config.firmware.checker.enabled:
            tasks.append(asyncio.create_task(self.firmware_checker.start()))

        # Start periodic cleanup task to prevent resource accumulation
        tasks.append(asyncio.create_task(self._periodic_cleanup()))

        console.print("[dim]Waiting for devices...[/dim]")

        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            logger.info("Provisioner stopping...")
        except Exception as e:
            logger.error(f"Background task failed: {e}", exc_info=True)
            # Cancel remaining tasks on failure
            for t in tasks:
                if not t.done():
                    t.cancel()

    async def stop(self) -> None:
        """Stop the provisioner."""
        self._running = False

        if self.port_manager:
            await self.port_manager.stop_bootp_listeners()
            await self.port_manager.stop_monitoring()
            await self.port_manager.cleanup()

        if self.firmware_checker:
            await self.firmware_checker.stop()

        cleanup_gpio()
        await telemetry.close()
        await close_db()

        logger.info("Provisioner stopped")

    async def _on_port_device_in_bootp(self, port_num: int, mac: str) -> None:
        """Handle a MikroTik device entering BOOTP/Netinstall mode.

        Fired by port_manager's BOOTP sniffer (after the same idempotency
        gates that _on_port_device_detected uses). Runs the same Netinstall
        pipeline the manual UI button triggers via /api/netinstall.
        """
        from .web.api import _run_netinstall, _run_clean_netinstall

        logger.info(
            f"Auto-Netinstall triggered on port {port_num} for {mac} — starting pipeline"
        )

        # Wake display if configured, same as device-detected path.
        # Don't gate on is_sleeping(): native X DPMS can turn off the screen
        # without our knowledge, and wake() is idempotent.
        from .display import get_display
        display = get_display()
        if display and display.wake_on_connect:
            await display.wake()
            from .web.websocket import notify_display_state
            await notify_display_state(sleeping=False)

        # Run as a cancellable task; mirror _on_port_device_detected behavior
        # so unexpected unplug during the long Netinstall window cleans up.
        selection = self.port_manager.take_netinstall_selection(port_num)
        if selection and selection[0] == "clean":
            task = asyncio.create_task(_run_clean_netinstall(self, port_num, selection[1]))
        else:
            state = self.port_manager.port_states.get(port_num)
            if state and state.clean_netinstall_blocked:
                logger.info("Clean Netinstall selection on port %s cannot start; gateway flow is suppressed", port_num)
                return
            task = asyncio.create_task(_run_netinstall(self, port_num))
        if port_num in self.port_manager.port_states:
            self.port_manager.port_states[port_num].provisioning_task = task

    async def _on_port_device_detected(
        self,
        port_num: int,
        device_type: str,
        device_ip: Optional[str],
    ) -> None:
        """Handle device detected on a VLAN port.

        Spawns provisioning as a separate task so it can be cancelled
        if the device is unexpectedly unplugged.

        device_ip may be None for passively-detected vendors (Evolution
        Digital), which are identified by MAC OUI and have no management IP.
        """
        logger.info(
            f"Device detected on port {port_num}: {device_type}"
            f"{' at ' + device_ip if device_ip else ' (passive/no-IP)'}"
        )
        state = self.port_manager.port_states.get(port_num) if self.port_manager is not None else None
        if state and state.clean_netinstall_blocked:
            state.clean_netinstall_blocked = False
            logger.info("Post-Netinstall detection on port %s is isolated from gateway provisioning", port_num)
            return

        # Wake display if configured.  Don't gate on is_sleeping(): native
        # X DPMS can turn off the screen without our knowledge, and wake()
        # is idempotent.
        from .display import get_display
        display = get_display()
        if display and display.wake_on_connect:
            logger.info("Waking display on device connect")
            await display.wake()
            from .web.websocket import notify_display_state
            await notify_display_state(sleeping=False)

        if not self.config.provisioning.auto_provision:
            logger.info("Automatic provisioning is disabled; device is ready for manual start")
            return

        handler_class = (
            self.handler_manager.handler_class_for(device_type)
            if self.handler_manager else None
        )
        if handler_class and getattr(handler_class, "needs_site_job", False):
            return

        # Spawn provisioning as a cancellable task
        task = asyncio.create_task(self._run_port_provisioning(port_num, device_type, device_ip))

        # Store task reference for cancellation on unexpected unplug
        if port_num in self.port_manager.port_states:
            self.port_manager.port_states[port_num].provisioning_task = task

    async def _run_port_provisioning(
        self, port_num: int, device_type: str, device_ip: Optional[str]
    ) -> None:
        """Run provisioning for a port device as a cancellable task.

        device_ip may be None for passively-detected vendors (Evolution Digital).
        """
        self.port_manager.mark_port_provisioning(port_num, True)
        cancelled = False

        success = False
        self._run_errors.pop(port_num, None)
        try:
            async with self._provisioning_semaphore:
                success = await self._provision_port_device(port_num, device_type, device_ip)
        except asyncio.CancelledError:
            logger.warning(f"Provisioning cancelled for port {port_num} (device unplugged)")
            cancelled = True
            success = False
        finally:
            if port_num in self.port_manager.port_states:
                state = self.port_manager.port_states[port_num]
                state.provisioning_task = None
                state.expecting_reboot = False
            # Don't overwrite state if cancelled — link-down handler already reset everything
            if not cancelled:
                # Carry the run's error into port state so the card, the
                # sheet, and the timeline show why it failed.
                self.port_manager.mark_port_provisioning(
                    port_num, False, success=success, error=self._run_errors.pop(port_num, None)
                )
                # The completion event is emitted inside _provision_port_device,
                # before mark_port_provisioning() can derive the terminal
                # workflow. Push the authoritative post-run state immediately
                # instead of waiting for the next two-second status broadcast.
                from .web.websocket import notify_port_change
                port_status = self.port_manager._get_single_port_status(port_num)
                await notify_port_change(port_num, port_status)

            # Push device info to equipment registry on success
            if success and not cancelled:
                await self._register_equipment(port_num, device_type)

    async def _register_equipment(self, port_num: int, device_type: str) -> None:
        """Push device metadata to equipment registry if configured."""
        registry_url = self.config.equipment_registry.url
        if not registry_url:
            return

        state = self.port_manager.port_states.get(port_num)
        if not state:
            return

        serial = state.device_serial
        mac = state.device_mac
        if not serial and not mac:
            logger.debug(f"Port {port_num} no serial/MAC available, skipping equipment registration")
            return

        from .equipment_registry import register_equipment
        await register_equipment(
            url=registry_url,
            api_key=self.config.equipment_registry.api_key,
            serial=serial or "",
            mac=mac or "",
            device_type=device_type,
            model=state.device_model,
        )

    async def _provision_port_device(
        self, port_num: int, device_type: str, device_ip: Optional[str],
        custom_credentials: Optional[Dict[str, str]] = None,
        provision_request=None,
        business_switch_job=None,
    ) -> bool:
        """Provision a device detected on a VLAN port.

        Device type is known from port detection.

        device_ip may be None for passively-detected vendors (Evolution Digital)
        which are identified only by MAC OUI and have no management IP.
        """
        from .db import get_db
        from .web.websocket import (
            notify_provisioning_started,
            notify_provisioning_progress,
            notify_provisioning_completed,
            notify_port_change,
        )
        from typing import Any, Optional, Union

        notifier = get_notifier()
        db = await get_db()

        # Get the VLAN interface for this port
        interface = self.port_manager.get_interface_for_port(port_num)
        logger.info(f"Provisioning {device_type} on port {port_num} via {interface}")

        # Reset checklist for new provisioning attempt
        self.port_manager.reset_checklist(port_num)

        # Passive vendors (Evolution Digital refurb routers) have no IP and
        # no login — dispatch to a dedicated flow that observes link/MAC only.
        if device_type == "evolution_digital":
            return await self._provision_evolution_digital(port_num, interface)

        # Create job record first (needed for progress notifications)
        record = ProvisioningRecord(
            port_number=port_num,
            device_type=device_type,
            mac_address="unknown",  # Will be updated after connection
            ip_address=device_ip,
            status=ProvisioningStatus.STARTED,
            started_at=datetime.now(),
        )
        job_id = await db.create_job(record)

        # Create progress callback to update checklist in real-time
        async def on_checklist_progress(
            step: str,
            success: Union[bool, str],
            detail: Optional[Any] = None,
        ):
            """Update checklist as each step completes."""
            logger.debug(f"Checklist progress: port={port_num} step={step} success={success} detail={detail}")

            # Track reboot state so unexpected link-loss can cancel provisioning
            if step == "reboot_started":
                self.port_manager.set_expecting_reboot(port_num, True)
                return  # Internal signal, don't update checklist or UI
            elif step == "reboot_ended":
                self.port_manager.set_expecting_reboot(port_num, False)
                return  # Internal signal, don't update checklist or UI

            if step == "step_plan":
                if isinstance(detail, list):
                    self.port_manager.set_step_plan(port_num, detail)
                port_status = self.port_manager._get_single_port_status(port_num)
                await notify_port_change(port_num, port_status)
                return

            # Send provisioning progress to update status bar in UI
            await notify_provisioning_progress(port_num, job_id, step)

            if step == "model_confirmed":
                # For model_confirmed, always store the model name (detail), not the boolean
                # This prevents "true" showing up when model is None
                self.port_manager.update_checklist(port_num, step, detail, detail)
            elif step == "device_info" and detail:
                # Parse device info: "mac:XX:XX:XX|serial:YYYY"
                mac = None
                serial = None
                for part in detail.split("|"):
                    if part.startswith("mac:"):
                        mac = part[4:] if part[4:] else None
                    elif part.startswith("serial:"):
                        serial = part[7:] if part[7:] else None
                if mac or serial:
                    self.port_manager.update_port_device_info(port_num, mac=mac, serial=serial)
                # Broadcast update and return (don't add device_info to checklist display)
                port_status = self.port_manager._get_single_port_status(port_num)
                await notify_port_change(port_num, port_status)
                return
            elif step == "firmware_status":
                # Store firmware status with version detail
                # success can be "current", detail is version like "v5.10.4"
                self.port_manager.update_checklist(
                    port_num, step, detail if detail else success, detail
                )
            elif step == "firmware_banks" and detail:
                # Parse firmware banks: "bank1:5.10.4|bank2:5.10.4|active:1"
                # Store as-is for UI - no need to reformat
                self.port_manager.update_checklist(
                    port_num, "firmware_banks", detail, detail
                )
            else:
                self.port_manager.update_checklist(port_num, step, success, detail)

            # Also update device info for model if available
            if step == "model_confirmed" and detail:
                self.port_manager.update_port_device_info(port_num, model=detail)

            # Broadcast the updated port status to UI
            port_status = self.port_manager._get_single_port_status(port_num)
            await notify_port_change(port_num, port_status)

        resolved = None  # ResolvedConfig; set at the config-resolution seam

        try:
            # Notify started via WebSocket and notifier
            await notify_provisioning_started(port_num, device_type, job_id)
            await notifier.notify_started(
                ip=device_ip,
                device_type=device_type,
                mac="unknown",
            )

            # Get config and firmware paths
            store = get_store()

            # For VLAN mode, we need to probe the device to get model info
            # since we only know the general type (cambium, tachyon, etc.)
            await db.update_job(job_id, status=ProvisioningStatus.DETECTING)
            await notify_provisioning_progress(port_num, job_id, "detecting", 10)

            # Get the interface for this port to ensure we probe the correct VLAN
            interface = self.port_manager.get_interface_for_port(port_num)

            # Use fingerprint module to get detailed device info
            fingerprint = await identify_device(device_ip, mac=None, interface=interface)

            # If re-fingerprint returned "unknown" but port detection already identified
            # the device type, fall back to the detected type. This happens when devices
            # (e.g., Tarana with gRPC-web) don't expose traditional HTTP signatures.
            if fingerprint.device_type == DeviceType.UNKNOWN and device_type:
                logger.warning(
                    f"Re-fingerprint returned unknown for {device_ip}, "
                    f"falling back to detected type: {device_type}"
                )
                fingerprint.device_type = DeviceType(device_type)

            # Update record with fingerprint info
            await db.update_job(
                job_id,
                device_model=fingerprint.model,
            )

            # Push fingerprint info to port state for immediate UI display
            if fingerprint.model:
                self.port_manager.update_port_device_info(
                    port_num,
                    model=fingerprint.model,
                    firmware_version=fingerprint.firmware_version,
                )
                # Broadcast the update so UI shows model immediately
                port_status = self.port_manager._get_single_port_status(port_num)
                await notify_port_change(port_num, port_status)

            handler_class = (
                self.handler_manager.handler_class_for(device_type)
                if self.handler_manager else None
            )
            if handler_class and handler_class.requires_model_preflight and not fingerprint.model:
                logger.info(
                    "Fingerprint did not include model for %s at %s; "
                    "running read-only handler info preflight before asset lookup",
                    device_type,
                    device_ip,
                )
                info_result = await self.handler_manager.login_and_get_info(
                    fingerprint=fingerprint,
                    ip=device_ip,
                    interface=interface,
                    custom_credentials=custom_credentials,
                )
                if info_result.success and info_result.device_info:
                    info = info_result.device_info
                    fingerprint.model = info.model
                    fingerprint.firmware_version = info.firmware_version
                    fingerprint.mac_address = info.mac_address
                    fingerprint.serial_number = info.serial_number

                    await db.update_job(
                        job_id,
                        device_model=info.model,
                        mac_address=info.mac_address or None,
                        serial_number=info.serial_number or None,
                        old_firmware=info.firmware_version,
                    )
                    self.port_manager.update_port_device_info(
                        port_num,
                        mac=info.mac_address,
                        serial=info.serial_number,
                        model=info.model,
                        firmware_version=info.firmware_version,
                    )
                    port_status = self.port_manager._get_single_port_status(port_num)
                    await notify_port_change(port_num, port_status)
                elif info_result.error_message:
                    logger.warning(
                        "Read-only info preflight failed for %s at %s: %s",
                        device_type,
                        device_ip,
                        info_result.error_message,
                    )

            # Resolve config layers (base template + optional role overlay).
            # With no role selected this is byte-identical to the old direct
            # store.get_config_template() lookup (pass-through fast path).
            job_context = JobContext(
                role=effective_role(
                    getattr(provision_request, "role", None),
                    self.config.provisioning.default_role,
                ),
            )
            if self.config_resolver is None:
                # Normally built in setup(); construct on demand for
                # callers that wire a Provisioner directly (tests).
                self.config_resolver = ConfigResolver(store, self.handler_manager)
            resolved = self.config_resolver.resolve(
                device_type,
                fingerprint.model,
                job_context,
            )
            for note in resolved.notes:
                logger.info(f"Config resolution note (port {port_num}): {note}")
            override_cfg, config_path = resolved.as_provision_args()

            # Check feature flags for per-device-type config application
            if config_path:
                flag_name = f"apply_config_{device_type}"
                if hasattr(self.config.features, flag_name) and not getattr(self.config.features, flag_name):
                    logger.info(f"Skipping config for {device_type} (feature flag '{flag_name}' is disabled)")
                    config_path = None

            # Check for device-specific override (requires MAC, get it from handler)
            override = override_cfg

            # Build device-type-specific config from settings + request overrides
            if device_type == "tarana":
                tarana_config = {}
                # Default operator_id from config.yaml
                settings_id = getattr(self.config.device_settings.tarana, 'operator_id', None)
                if settings_id is not None:
                    tarana_config["operator_id"] = settings_id
                # Override from provision request (UI)
                if provision_request and getattr(provision_request, 'operator_id', None) is not None:
                    tarana_config["operator_id"] = provision_request.operator_id
                if tarana_config:
                    override = tarana_config

            # Get firmware info
            firmware_info = self.firmware_manager.get_firmware_file(
                device_type,
                fingerprint.model,
            )
            logger.info(f"Firmware lookup for {device_type}/{fingerprint.model}: {firmware_info}")

            expected_firmware = None
            firmware_path = None
            firmware_current = False

            if firmware_info:
                if not self.firmware_manager.verify_checksum(firmware_info):
                    raise ValueError(
                        f"Firmware checksum verification failed for {firmware_info.filename}"
                    )

                # Always pass firmware path and expected version to handler
                # The handler will check individual bank versions and decide what to update
                firmware_path = str(firmware_info.path)
                expected_firmware = firmware_info.version

                # Check if running firmware matches expected (hint for handler)
                if fingerprint.firmware_version:
                    if not self.firmware_manager.needs_update(
                        device_type,
                        fingerprint.firmware_version,
                        fingerprint.model,
                    ):
                        logger.info(f"Running firmware {fingerprint.firmware_version} matches expected {expected_firmware}")
                        firmware_current = True
                    else:
                        logger.info(f"Running firmware {fingerprint.firmware_version} differs from expected {expected_firmware}")

                logger.info(f"Firmware file: {firmware_path} (expected version: {expected_firmware})")
            else:
                logger.warning(f"No firmware file found for {device_type}/{fingerprint.model}")

            # Run provisioning
            await db.update_job(job_id, status=ProvisioningStatus.CONFIGURING)
            await notify_provisioning_progress(port_num, job_id, "configuring", 30)

            # Create firmware lookup callback for model-specific re-lookup
            def firmware_lookup(device_type: str, model: str) -> tuple:
                fw_info = self.firmware_manager.get_firmware_file(device_type, model)
                if fw_info:
                    if not self.firmware_manager.verify_checksum(fw_info):
                        raise ValueError(
                            f"Firmware checksum verification failed for {fw_info.filename}"
                        )
                    return str(fw_info.path), fw_info.version
                return None, None

            result = await self.handler_manager.provision_device(
                fingerprint=fingerprint,
                ip=device_ip,
                config=override,
                config_path=str(config_path) if config_path else None,
                firmware_path=firmware_path,
                expected_firmware=expected_firmware,
                dual_bank=self.config.firmware.dual_bank_update,
                interface=interface,
                firmware_current=firmware_current,
                on_progress=on_checklist_progress,
                firmware_lookup_callback=firmware_lookup,
                custom_credentials=custom_credentials,
                config_backup=self.config.features.config_backup,
                business_switch_job=business_switch_job,
            )

            # Update MAC address and serial in checklist and DB if we got device info
            if result.device_info:
                if result.device_info.mac_address:
                    await db.update_job(job_id, mac_address=result.device_info.mac_address)

                # Restore the full summary after any firmware-reboot link flap.
                # Some handlers cannot read a MAC, but their detected model is
                # still valid and must not remain null in /api/ports.
                final_firmware = result.new_firmware or result.device_info.firmware_version
                self.port_manager.update_port_device_info(
                    port_num,
                    mac=result.device_info.mac_address,
                    serial=result.device_info.serial_number,
                    model=result.device_info.model,
                    firmware_version=final_firmware,
                )

                # Device override provisioning (gated by feature flag)
                if self.config.features.device_overrides and result.device_info.mac_address:
                    override = store.get_device_override(result.device_info.mac_address)
                    if override:
                        logger.info(
                            f"Found device override for {result.device_info.mac_address}, "
                            "applying additional config"
                        )
                        await self.handler_manager.provision_device(
                            fingerprint=fingerprint,
                            ip=device_ip,
                            config=override,
                            config_path=None,
                            firmware_path=None,
                            expected_firmware=None,
                            dual_bank=False,
                            interface=interface,
                        )

            # Update job record
            if result.success:
                await db.update_job(
                    job_id,
                    status=ProvisioningStatus.COMPLETED,
                    old_firmware=result.old_firmware,
                    new_firmware=result.new_firmware,
                    config_applied=result.config_applied,
                    completed_at=datetime.now(),
                )

                # Update inventory
                if result.device_info:
                    await db.update_inventory(
                        mac_address=result.device_info.mac_address or "unknown",
                        device_type=result.device_info.device_type,
                        device_model=result.device_info.model,
                        serial_number=result.device_info.serial_number,
                        firmware=result.new_firmware or result.old_firmware,
                        config=result.config_applied,
                    )

                await notify_provisioning_completed(port_num, job_id, True, {
                    "device_type": device_type,
                    "firmware": result.new_firmware or result.old_firmware,
                    "config": result.config_applied,
                })
                await notifier.notify_completed(result)

                await telemetry.emit({
                    "event": "provisioning_completed",
                    "device_type": device_type,
                    "device_model": result.device_info.model if result.device_info else None,
                    "success": True,
                })

                logger.info(f"Provisioning completed for {device_type} on port {port_num}")
                return True

            else:
                await db.update_job(
                    job_id,
                    status=ProvisioningStatus.FAILED,
                    error_message=result.error_message,
                    completed_at=datetime.now(),
                )

                # Persist the retry reason in port state so page refreshes and
                # WebSocket reconnects render the same contextual action.
                self._run_errors[port_num] = result.error_message
                self.port_manager.set_needs_credentials(
                    port_num, result.needs_credentials
                )
                self.port_manager.set_result_reason(
                    port_num, result_reason_for(result)
                )

                # If credentials failed, send special notification to prompt UI
                if result.needs_credentials:
                    from .web.websocket import notify_credentials_required
                    await notify_credentials_required(
                        port_num, device_type, device_ip, result.error_message
                    )

                await notify_provisioning_completed(port_num, job_id, False, {
                    "error": result.error_message,
                    "needs_credentials": result.needs_credentials,
                })
                await notifier.notify_failed(result, device_ip)

                await telemetry.emit({
                    "event": "provisioning_completed",
                    "device_type": device_type,
                    "device_model": result.device_info.model if result.device_info else None,
                    "success": False,
                })

                logger.error(f"Provisioning failed for {device_type} on port {port_num}: {result.error_message}")
                return False

        except Exception as e:
            logger.exception(f"Provisioning error for {device_type} on port {port_num}")
            await db.update_job(
                job_id,
                status=ProvisioningStatus.FAILED,
                error_message=str(e),
                completed_at=datetime.now(),
            )
            await notify_provisioning_completed(port_num, job_id, False, {
                "error": str(e),
            })

            from .handlers.base import ProvisioningResult
            result = ProvisioningResult(success=False, error_message=str(e))
            self._run_errors[port_num] = "Unexpected error: %s" % str(e)[:120]
            await notifier.notify_failed(result, device_ip)
            return False
        finally:
            # Composed config artifacts are job-scoped; remove them.
            if resolved is not None:
                resolved.cleanup()

    async def _provision_evolution_digital(
        self,
        port_num: int,
        interface: Optional[str],
    ) -> bool:
        """Passive qualification flow for Evolution Digital refurb routers.

        No login, no firmware, no config — observe link behaviour over a
        short watch window, classify CLEAN/BURST/DEFECT, and report PASS/FAIL.
        """
        from .db import get_db
        from .handlers.evolution_digital import EvolutionDigitalHandler
        from .web.websocket import (
            notify_provisioning_started,
            notify_provisioning_progress,
            notify_provisioning_completed,
            notify_port_change,
        )

        notifier = get_notifier()
        db = await get_db()

        state = self.port_manager.port_states.get(port_num)
        mac = state.device_mac if state else None

        record = ProvisioningRecord(
            port_number=port_num,
            device_type="evolution_digital",
            mac_address=mac or "unknown",
            ip_address="",
            status=ProvisioningStatus.STARTED,
            started_at=datetime.now(),
        )
        job_id = await db.create_job(record)

        async def on_progress(step: str, status, detail: Optional[str] = None):
            """Forward handler progress into the port's checklist + UI."""
            await notify_provisioning_progress(port_num, job_id, step)
            if step == "device_info" and detail:
                _mac = None
                for part in detail.split("|"):
                    if part.startswith("mac:") and part[4:]:
                        _mac = part[4:]
                if _mac:
                    self.port_manager.update_port_device_info(port_num, mac=_mac)
                port_status = self.port_manager._get_single_port_status(port_num)
                await notify_port_change(port_num, port_status)
                return
            # Steps whose display value is the detail string (vendor brand,
            # flap count, reason text). Status is just a "fired" bit for these.
            detail_steps = {"model_confirmed", "vendor_oui", "flap_count", "result_reason"}
            if step in detail_steps:
                self.port_manager.update_checklist(port_num, step, detail or "")
            else:
                self.port_manager.update_checklist(port_num, step, status)
            port_status = self.port_manager._get_single_port_status(port_num)
            await notify_port_change(port_num, port_status)

        try:
            await notify_provisioning_started(port_num, "evolution_digital", job_id)
            await notifier.notify_started(
                ip="(no-ip)",
                device_type="evolution_digital",
                mac=mac or "unknown",
            )

            handler = EvolutionDigitalHandler(
                port_manager=self.port_manager,
                port_num=port_num,
                interface=interface,
            )
            result = await handler.provision(on_progress=on_progress)

            status_str = ProvisioningStatus.COMPLETED if result.passed else ProvisioningStatus.FAILED
            await db.update_job(
                job_id,
                status=status_str,
                mac_address=result.primary_mac or "unknown",
                error_message=None if result.passed else result.reason,
                config_applied=None,
                completed_at=datetime.now(),
            )

            await notify_provisioning_completed(
                port_num,
                job_id,
                result.passed,
                {
                    "device_type": "evolution_digital",
                    "verdict": result.verdict,
                    "reason": result.reason,
                    "flap_count": result.flap_count,
                    "partner_port_connected": result.partner_port_connected,
                    "vendor_oui": result.vendor_oui,
                    "vendor_name": result.vendor_name,
                    "caution": result.caution,
                    "mac": result.primary_mac,
                },
            )

            from .handlers.base import ProvisioningResult, DeviceInfo
            pr = ProvisioningResult(
                success=result.passed,
                device_info=DeviceInfo(
                    device_type="evolution_digital",
                    mac_address=result.primary_mac,
                    model="Evolution Digital",
                ),
                error_message=None if result.passed else result.reason,
            )
            if result.passed:
                await notifier.notify_completed(pr)
            else:
                await notifier.notify_failed(pr, None)

            await telemetry.emit({
                "event": "provisioning_completed",
                "device_type": "evolution_digital",
                "device_model": "Evolution Digital",
                "success": result.passed,
                "verdict": result.verdict,
                "flap_count": result.flap_count,
                "partner_port_connected": result.partner_port_connected,
            })

            logger.info(
                f"ED qualification port {port_num}: "
                f"verdict={result.verdict} passed={result.passed} "
                f"partner={result.partner_port_connected} flaps={result.flap_count} "
                f"reason={result.reason}"
            )
            return result.passed

        except Exception as e:
            logger.exception(f"ED qualification error on port {port_num}")
            await db.update_job(
                job_id,
                status=ProvisioningStatus.FAILED,
                error_message=str(e),
                completed_at=datetime.now(),
            )
            await notify_provisioning_completed(port_num, job_id, False, {"error": str(e)})
            return False


def setup_logging(level: str = "INFO", log_file: Optional[str] = None) -> None:
    """Configure logging."""
    handlers = [
        RichHandler(
            console=console,
            show_time=True,
            show_path=False,
            rich_tracebacks=True,
        )
    ]

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=50 * 1024 * 1024,  # 50 MB per file
            backupCount=3,
        ))

    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format="%(message)s",
        handlers=handlers,
    )


async def async_main(config_path: str) -> None:
    """Async main entry point."""
    # Load configuration
    try:
        config = load_config(config_path)
        set_config(config)
    except Exception as e:
        console.print(f"[red]Failed to load configuration: {e}[/red]")
        sys.exit(1)

    # Setup logging
    setup_logging(config.logging.level, config.logging.file)

    # Create and run provisioner
    provisioner = Provisioner(config)

    # Handle shutdown signals
    loop = asyncio.get_event_loop()

    def shutdown_handler():
        logger.info("Shutdown signal received")
        asyncio.create_task(provisioner.stop())

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, shutdown_handler)

    try:
        await provisioner.setup()
        await provisioner.run()
    except KeyboardInterrupt:
        pass
    finally:
        await provisioner.stop()


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Network Device Auto-Provisioner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-c", "--config",
        default="config.yaml",
        help="Path to configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 0.1.0",
    )

    args = parser.parse_args()

    console.print("[bold blue]Network Device Auto-Provisioner[/bold blue]")
    console.print()

    asyncio.run(async_main(args.config))


if __name__ == "__main__":
    main()
