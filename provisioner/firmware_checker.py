"""Background firmware checker service.

Periodically checks vendor firmware sources for new versions,
optionally downloads them, and updates the local manifest.
"""

import asyncio
import hashlib
import logging
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Type

import aiohttp
import yaml

from .firmware import FirmwareManager
from .firmware_sources.base import BaseFirmwareSource, RemoteFirmwareInfo
from .vendor_registry import firmware_source_map

logger = logging.getLogger(__name__)


class FirmwareChecker:
    """Background service that periodically checks for firmware updates.

    Follows the same singleton pattern as Notifier and telemetry.
    """

    # vendor -> source class, derived from the VendorSpec registry
    # (Story 6 / #76). Lookup-only (.get); Tarana has no source
    # (documented exception: manual firmware upload).
    SOURCE_MAP: Dict[str, Type[BaseFirmwareSource]] = firmware_source_map()

    # Cleanup constants
    MAX_UPDATE_ENTRIES = 100  # Maximum entries in _available_updates
    UPDATE_TTL_HOURS = 168    # 7 days

    @staticmethod
    def _config_value(config: object, key: str, default=None):
        """Read a config value from dicts or objects."""
        if isinstance(config, dict):
            return config.get(key, default)
        return getattr(config, key, default)

    def __init__(
        self,
        config: dict,
        firmware_manager: FirmwareManager,
        firmware_path: Path,
        notifier=None,
    ):
        """Initialize the firmware checker.

        Args:
            config: FirmwareCheckerConfig as dict with keys:
                    enabled, default_check_interval, default_auto_download, sources.
            firmware_manager: Existing FirmwareManager for version comparison.
            firmware_path: Base path to firmware directory (e.g. /var/lib/provisioner/repo/firmware).
            notifier: Optional Notifier for sending update notifications.
        """
        self.config = config
        self.firmware_manager = firmware_manager
        self.firmware_path = Path(firmware_path)
        self.notifier = notifier

        self._sources: Dict[str, BaseFirmwareSource] = {}
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._last_check: Dict[str, Optional[str]] = {}
        # Store (firmware_info, timestamp) tuples for TTL-based cleanup
        self._available_updates: List[Tuple[RemoteFirmwareInfo, float]] = []

        # Initialize enabled sources
        sources_config = config.get("sources") if isinstance(config, dict) else getattr(config, "sources", {})
        if not sources_config:
            try:
                from .config import _default_firmware_sources
                sources_config = _default_firmware_sources()
                logger.warning("Firmware checker sources not configured; using defaults")
            except Exception as e:
                logger.error(f"Failed to load default firmware sources: {e}")
                sources_config = {}
        if not isinstance(sources_config, dict):
            logger.warning(f"Invalid firmware sources config type: {type(sources_config)}")
            sources_config = {}

        # Backward compatibility: if user config defines only older vendor keys,
        # merge in any missing defaults (e.g., newly added sources).
        try:
            from .config import _default_firmware_sources
            default_sources = _default_firmware_sources()
            for vendor, default_cfg in default_sources.items():
                if vendor not in sources_config:
                    sources_config[vendor] = default_cfg
                    logger.info(f"Added missing firmware source config from defaults: {vendor}")
        except Exception as e:
            logger.debug(f"Could not merge default firmware sources: {e}")

        for vendor, source_config in sources_config.items():
            if not self._config_value(source_config, "enabled", True):
                continue
            source_class = self.SOURCE_MAP.get(vendor)
            if source_class:
                self._sources[vendor] = source_class(source_config)
                logger.info(f"Firmware source enabled: {vendor}")
            else:
                logger.warning(f"Unknown firmware source vendor: {vendor}")

    async def start(self) -> None:
        """Start the background check loop."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._check_loop())
        logger.info(
            f"Firmware checker started with {len(self._sources)} source(s): "
            f"{', '.join(self._sources.keys())}"
        )

    async def stop(self) -> None:
        """Stop checking."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("Firmware checker stopped")

    async def set_enabled(self, enabled: bool) -> None:
        """Enable or disable the checker at runtime."""
        self.config["enabled"] = enabled
        if enabled and not self._running:
            await self.start()
        elif not enabled and self._running:
            await self.stop()

    async def _check_loop(self) -> None:
        """Main loop: check each vendor on its configured interval."""
        # Initial delay to let the provisioner finish startup
        await asyncio.sleep(10)

        while self._running:
            # Cleanup stale entries at start of each cycle
            self._cleanup_old_updates()

            for vendor, source in self._sources.items():
                interval = self._config_value(
                    source.config,
                    "check_interval",
                    self.config.get("default_check_interval", 86400),
                )
                last = self._last_check.get(vendor)
                if last:
                    elapsed = (datetime.now() - datetime.fromisoformat(last)).total_seconds()
                    if elapsed < interval:
                        continue

                try:
                    await self._check_vendor(vendor, source)
                except Exception as e:
                    logger.error(f"Firmware check failed for {vendor}: {e}")

                self._last_check[vendor] = datetime.now().isoformat()

            # Sleep between poll cycles (check if any vendor is due every 60s)
            await asyncio.sleep(60)

    async def _check_vendor(
        self,
        vendor: str,
        source: BaseFirmwareSource,
        results: Optional[list[RemoteFirmwareInfo]] = None,
    ) -> None:
        """Check a single vendor for updates."""
        logger.info(f"Checking {vendor} for firmware updates...")
        remote_list = await source.check_for_updates()

        if not remote_list:
            logger.debug(f"No firmware found from {vendor} source")
            return

        new_count = 0
        for remote_fw in remote_list:
            # Compare with local firmware
            local_version = self.firmware_manager.get_latest_version(
                vendor, remote_fw.model
            )

            if local_version and self.firmware_manager._compare_versions(
                remote_fw.version, local_version
            ) <= 0:
                continue  # Already have this version or newer

            logger.info(
                f"New firmware available: {vendor}/{remote_fw.model} "
                f"{remote_fw.version} (local: {local_version or 'none'})"
            )
            new_count += 1

            if results is not None:
                self._append_result(results, remote_fw)

            auto_download = self._config_value(
                source.config,
                "auto_download",
                self.config.get("default_auto_download", False),
            )

            if auto_download:
                await self._download_firmware(vendor, remote_fw, source)
            else:
                self._add_available_update(remote_fw)
                await self._notify_update_available(vendor, remote_fw, local_version)

        if new_count:
            logger.info(f"{vendor}: {new_count} new firmware version(s) found")
        else:
            logger.info(f"{vendor}: all firmware is up to date")

    @staticmethod
    def _validate_firmware_filename(filename: str) -> str:
        """Reject unsafe or path-traversing remote firmware filenames."""
        name = (filename or "").strip()
        if (
            not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or "\x00" in name
        ):
            raise ValueError(f"Unsafe firmware filename: {filename!r}")
        return name

    @staticmethod
    def _compute_sha256(path: Path) -> str:
        """Compute lowercase hex SHA-256 digest of a file."""
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    async def _download_firmware(
        self,
        vendor: str,
        remote_fw: RemoteFirmwareInfo,
        source: BaseFirmwareSource,
    ) -> None:
        """Download firmware and update manifest."""
        safe_filename = self._validate_firmware_filename(remote_fw.filename)
        vendor_dir = self.firmware_path / vendor
        vendor_dir.mkdir(parents=True, exist_ok=True)
        dest_path = vendor_dir / safe_filename
        if not dest_path.resolve().is_relative_to(vendor_dir.resolve()):
            raise ValueError(f"Firmware path escapes vendor directory: {safe_filename!r}")

        if dest_path.exists():
            logger.info(f"Firmware file already exists: {dest_path}")
            return

        # Download to temp file then rename (atomic)
        tmp_path = dest_path.with_suffix(dest_path.suffix + ".tmp")
        try:
            success = await source.download(remote_fw, tmp_path)
            if not success:
                tmp_path.unlink(missing_ok=True)
                return

            actual_sha256 = self._compute_sha256(tmp_path)
            if remote_fw.sha256:
                if actual_sha256.lower() != remote_fw.sha256.strip().lower():
                    logger.error(
                        "Checksum mismatch for downloaded firmware %s: expected %s, got %s",
                        safe_filename,
                        remote_fw.sha256,
                        actual_sha256,
                    )
                    tmp_path.unlink(missing_ok=True)
                    return
            else:
                remote_fw.sha256 = actual_sha256

            os.chmod(tmp_path, 0o640)
            os.replace(tmp_path, dest_path)
            logger.info(f"Downloaded firmware: {dest_path}")

            # Update manifest.yaml
            self._update_manifest(vendor, remote_fw)

            # Reload manifest in FirmwareManager
            self.firmware_manager.reload_manifest()

            # Remove from pending updates if it was there
            self._available_updates = [
                (u, ts) for u, ts in self._available_updates
                if not (u.vendor == vendor and u.model == remote_fw.model
                        and u.version == remote_fw.version)
            ]

            # Notify about successful download
            await self._notify_firmware_downloaded(vendor, remote_fw)

        except Exception as e:
            logger.error(f"Failed to download {remote_fw.filename}: {e}")
            tmp_path.unlink(missing_ok=True)

    def _update_manifest(self, vendor: str, remote_fw: RemoteFirmwareInfo) -> None:
        """Add/update entry in manifest.yaml atomically."""
        manifest_path = self.firmware_path.parent / "manifest.yaml"
        manifest = {}
        if manifest_path.exists():
            with open(manifest_path) as f:
                manifest = yaml.safe_load(f) or {}

        firmware_section = manifest.setdefault("firmware", {})
        vendor_section = firmware_section.setdefault(vendor, {})

        key = remote_fw.model or "default"
        vendor_section[key] = {
            "version": remote_fw.version,
            "file": remote_fw.filename,
        }
        if remote_fw.sha256:
            vendor_section[key]["sha256"] = remote_fw.sha256
        vendor_section[key]["auto_downloaded"] = True
        vendor_section[key]["downloaded_at"] = datetime.now().isoformat()

        tmp_manifest = manifest_path.with_suffix(".yaml.tmp")
        with open(tmp_manifest, "w") as f:
            yaml.dump(manifest, f, default_flow_style=False, sort_keys=False)
        os.chmod(tmp_manifest, 0o640)
        os.replace(tmp_manifest, manifest_path)

        logger.info(f"Updated manifest: {vendor}/{key} -> {remote_fw.version}")

    async def _notify_update_available(
        self,
        vendor: str,
        remote_fw: RemoteFirmwareInfo,
        local_version: Optional[str],
    ) -> None:
        """Send notification about available firmware update."""
        if not self.notifier:
            return

        try:
            await self.notifier._send_notifications(
                title="New Firmware Available",
                message=(
                    f"{vendor} {remote_fw.model}: {remote_fw.version} "
                    f"(current: {local_version or 'none'})"
                ),
                level="info",
                fields={
                    "Vendor": vendor,
                    "Model": remote_fw.model,
                    "Version": remote_fw.version,
                    "Current": local_version or "none",
                    "Download URL": remote_fw.download_url,
                },
            )
        except Exception as e:
            logger.debug(f"Failed to send update notification: {e}")

    async def _notify_firmware_downloaded(
        self,
        vendor: str,
        remote_fw: RemoteFirmwareInfo,
    ) -> None:
        """Send notification about downloaded firmware."""
        if not self.notifier:
            return

        try:
            await self.notifier._send_notifications(
                title="Firmware Downloaded",
                message=f"Downloaded {vendor} {remote_fw.model} {remote_fw.version}",
                level="success",
                fields={
                    "Vendor": vendor,
                    "Model": remote_fw.model,
                    "Version": remote_fw.version,
                    "File": remote_fw.filename,
                },
            )
        except Exception as e:
            logger.debug(f"Failed to send download notification: {e}")

    async def check_now(self, vendor: Optional[str] = None) -> list[RemoteFirmwareInfo]:
        """Manually trigger firmware check.

        Args:
            vendor: Optional vendor to check. None = check all.

        Returns:
            List of new firmware found.
        """
        results = []
        sources = (
            {vendor: self._sources[vendor]}
            if vendor and vendor in self._sources
            else self._sources
        )

        for v, source in sources.items():
            try:
                await self._check_vendor(v, source, results=results)
                self._last_check[v] = datetime.now().isoformat()
            except Exception as e:
                logger.error(f"Manual firmware check failed for {v}: {e}")

        return results

    def _add_available_update(self, remote_fw: RemoteFirmwareInfo) -> None:
        """Add to available updates if not already present."""
        key = (remote_fw.vendor, remote_fw.model, remote_fw.version)
        for fw, _ in self._available_updates:
            if (fw.vendor, fw.model, fw.version) == key:
                return
        self._available_updates.append((remote_fw, time.time()))

    def _cleanup_old_updates(self) -> int:
        """Remove firmware updates older than UPDATE_TTL_HOURS.

        Returns:
            Number of entries removed.
        """
        cutoff = time.time() - (self.UPDATE_TTL_HOURS * 3600)
        old_count = len(self._available_updates)
        # Filter by TTL, then keep only the most recent MAX_UPDATE_ENTRIES
        self._available_updates = [
            (fw, ts) for fw, ts in self._available_updates
            if ts > cutoff
        ][-self.MAX_UPDATE_ENTRIES:]
        removed = old_count - len(self._available_updates)
        if removed:
            logger.info(f"Cleaned up {removed} stale firmware update entries")
        return removed

    @staticmethod
    def _append_result(results: list[RemoteFirmwareInfo], remote_fw: RemoteFirmwareInfo) -> None:
        """Append result if not already present."""
        key = (remote_fw.vendor, remote_fw.model, remote_fw.version)
        for fw in results:
            if (fw.vendor, fw.model, fw.version) == key:
                return
        results.append(remote_fw)

    async def download_specific(
        self,
        vendor: str,
        model: str,
        version: str,
    ) -> bool:
        """Download a specific firmware that was found during check.

        Args:
            vendor: Vendor name.
            model: Model/product identifier.
            version: Version string.

        Returns:
            True if download succeeded.
        """
        # Find in available updates
        target = None
        for fw, _ in self._available_updates:
            if fw.vendor == vendor and fw.model == model and fw.version == version:
                target = fw
                break

        if not target:
            logger.error(f"Firmware not found in available updates: {vendor}/{model}/{version}")
            return False

        source = self._sources.get(vendor)
        if not source:
            logger.error(f"No source configured for vendor: {vendor}")
            return False

        await self._download_firmware(vendor, target, source)
        return True

    @staticmethod
    def _read_source_channel(source: BaseFirmwareSource) -> str:
        """Read raw channel string from source config."""
        if isinstance(source.config, dict):
            channel = source.config.get("channel", "release")
            if isinstance(channel, str):
                return channel
            return "release"
        if hasattr(source.config, "effective_channel"):
            return source.config.effective_channel
        channel = getattr(source.config, "channel", "release")
        return channel if isinstance(channel, str) else "release"

    def get_supported_channels(self, vendor: str) -> list[str]:
        """Get supported channels for a vendor source."""
        source = self._sources.get(vendor)
        if not source:
            return []
        if hasattr(source, "get_supported_channels"):
            channels = source.get_supported_channels()
            if isinstance(channels, list) and channels:
                return channels
        return ["release", "beta"]

    def normalize_channel(self, vendor: str, channel: str) -> Optional[str]:
        """Normalize/validate a channel for the given vendor source."""
        source = self._sources.get(vendor)
        if not source:
            return None

        raw = (channel or "").strip().lower()
        if raw == "all":
            logger.warning("Firmware channel 'all' is deprecated; using default channel")
            raw = ""

        if hasattr(source, "normalize_channel"):
            normalized = source.normalize_channel(raw)
        else:
            normalized = raw or "release"

        supported = self.get_supported_channels(vendor)
        if normalized in supported:
            return normalized

        return supported[0] if supported else None

    def _get_source_channel(self, vendor: str, source: BaseFirmwareSource) -> str:
        """Get effective channel value for API display."""
        raw = self._read_source_channel(source)
        normalized = self.normalize_channel(vendor, raw)
        return normalized or "release"

    def get_status(self) -> dict:
        """Return current status for API."""
        return {
            "enabled": self.config.get("enabled", False),
            "running": self._running,
            "sources": {
                vendor: {
                    "enabled": source.config.get("enabled", True) if isinstance(source.config, dict) else getattr(source.config, "enabled", True),
                    "last_check": self._last_check.get(vendor),
                    "auto_download": source.config.get(
                        "auto_download",
                        self.config.get("default_auto_download", False),
                    ) if isinstance(source.config, dict) else getattr(source.config, "auto_download", False),
                    "channel": self._get_source_channel(vendor, source),
                    "channel_options": self.get_supported_channels(vendor),
                }
                for vendor, source in self._sources.items()
            },
            "available_updates": [
                {
                    "vendor": fw.vendor,
                    "model": fw.model,
                    "version": fw.version,
                    "filename": fw.filename,
                    "download_url": fw.download_url,
                    "channel": fw.channel,
                }
                for fw, _ in self._available_updates
            ],
        }


# Singleton pattern (matches notifier.py, telemetry.py)
_checker: Optional[FirmwareChecker] = None


def init_firmware_checker(
    config: dict,
    firmware_manager: FirmwareManager,
    firmware_path,
    notifier=None,
) -> FirmwareChecker:
    """Initialize the global firmware checker instance."""
    global _checker
    _checker = FirmwareChecker(
        config=config,
        firmware_manager=firmware_manager,
        firmware_path=firmware_path,
        notifier=notifier,
    )
    return _checker


def get_firmware_checker() -> Optional[FirmwareChecker]:
    """Get the global firmware checker instance."""
    return _checker
