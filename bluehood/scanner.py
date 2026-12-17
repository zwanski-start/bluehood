"""Bluetooth scanning module using bleak (BLE) and hcitool (classic)."""

import asyncio
import logging
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

import aiohttp
from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

try:
    from mac_vendor_lookup import AsyncMacLookup, MacLookup, BaseMacLookup
    HAS_MAC_LOOKUP = True
except ImportError:
    HAS_MAC_LOOKUP = False

# Online API for vendor lookup fallback
MACVENDORS_API_URL = "https://api.macvendors.com/"

from .classifier import is_macos_uuid
from .config import SCAN_DURATION, BLUETOOTH_ADAPTER, CLASSIC_BLUETOOTH_ADAPTER, DATA_DIR
from .esphome_proxy import ESPHomeProxyManager, ProxyConfig

logger = logging.getLogger(__name__)

# Configure mac-vendor-lookup to use BLUEHOOD_DATA_DIR for caching
if HAS_MAC_LOOKUP:
    BaseMacLookup.cache_path = str(DATA_DIR / "mac-vendors.txt")


# Bluetooth device class codes for classification
# See: https://www.bluetooth.com/specifications/assigned-numbers/baseband/
BT_CLASS_MAJOR = {
    0x01: "computer",
    0x02: "phone",
    0x03: "network",  # LAN/Network Access Point
    0x04: "audio",    # Audio/Video
    0x05: "peripheral",  # Keyboard, mouse, etc.
    0x06: "imaging",  # Printer, scanner, camera
    0x07: "wearable",
    0x08: "toy",
    0x09: "health",
}

BT_CLASS_MINOR_AUDIO = {
    0x01: "headset",
    0x02: "handsfree",
    0x04: "microphone",
    0x05: "speaker",
    0x06: "headphones",
    0x07: "portable_audio",
    0x08: "car_audio",
}

BT_CLASS_MINOR_PHONE = {
    0x01: "cellular",
    0x02: "cordless",
    0x03: "smartphone",
}


@dataclass
class BluetoothAdapter:
    """Represents a Bluetooth adapter."""
    name: str  # e.g., "hci0"
    address: str  # MAC address
    alias: str  # Friendly name


@dataclass
class ScannedDevice:
    """A device found during a scan."""
    mac: str
    name: Optional[str]
    rssi: int
    vendor: Optional[str] = None
    service_uuids: list[str] = None  # BLE service UUIDs for fingerprinting
    bt_type: str = "ble"  # "ble" or "classic"
    device_class: Optional[int] = None  # Classic Bluetooth device class

    def __post_init__(self):
        if self.service_uuids is None:
            self.service_uuids = []


def parse_device_class(device_class: int) -> tuple[str, Optional[str]]:
    """Parse Bluetooth device class into major and minor categories."""
    if device_class is None:
        return "unknown", None

    # Major device class is bits 8-12
    major = (device_class >> 8) & 0x1F
    # Minor device class is bits 2-7
    minor = (device_class >> 2) & 0x3F

    major_type = BT_CLASS_MAJOR.get(major, "unknown")

    minor_type = None
    if major == 0x04:  # Audio
        minor_type = BT_CLASS_MINOR_AUDIO.get(minor)
    elif major == 0x02:  # Phone
        minor_type = BT_CLASS_MINOR_PHONE.get(minor)

    return major_type, minor_type


def list_adapters() -> list[BluetoothAdapter]:
    """List available Bluetooth adapters."""
    adapters = []
    try:
        # Use bluetoothctl to list adapters
        result = subprocess.run(
            ["bluetoothctl", "list"],
            capture_output=True,
            text=True,
            timeout=5
        )
        idx = 0
        for line in result.stdout.strip().split("\n"):
            if line.startswith("Controller"):
                parts = line.split()
                if len(parts) >= 3:
                    address = parts[1]
                    alias = " ".join(parts[2:])
                    # Assume hci naming convention
                    hci_name = f"hci{idx}"
                    idx += 1
                    adapters.append(BluetoothAdapter(
                        name=hci_name,
                        address=address,
                        alias=alias
                    ))
    except FileNotFoundError:
        logger.warning("bluetoothctl not found - install bluez-utils")
    except Exception as e:
        logger.warning(f"Could not list adapters: {e}")
    return adapters


VENDOR_DB_MAX_AGE_DAYS = 7
VENDOR_DB_UPDATE_TIMEOUT = 30
VENDOR_NOT_FOUND_TTL_SECONDS = 24 * 60 * 60
VENDOR_NOT_FOUND_CACHE_MAX = 4096

_PROCESS_START = time.monotonic()
_MIN_UPTIME_FOR_EXIT = 180  # 3 min — prevents crash loops after failed recovery
_BACKOFF_SLEEP = 300  # 5 min sleep if restart didn't help

RFKILL_SYSFS = "/sys/class/rfkill/rfkill0/state"


class BluetoothScanner:
    """Bluetooth LE and classic scanner."""

    def __init__(
        self,
        adapter: Optional[str] = None,
        classic_adapter: Optional[str] = None,
        proxies: Optional[list[ProxyConfig]] = None,
        local_scan: bool = True,
    ):
        self.adapter = adapter or BLUETOOTH_ADAPTER
        self.local_scan = local_scan
        self.proxies = ESPHomeProxyManager(proxies or [])
        self.classic_adapter = classic_adapter or CLASSIC_BLUETOOTH_ADAPTER or self.adapter
        self._use_dual_adapter = (
            self.classic_adapter is not None
            and self.adapter is not None
            and self.classic_adapter != self.adapter
        )
        self._mac_lookup: Optional[AsyncMacLookup] = None
        self._vendor_cache: dict[str, Optional[str]] = {}
        # Confirmed unknown OUIs are cached briefly to avoid repeated API 404s.
        self._vendor_not_found_cache: dict[str, float] = {}
        self._vendor_oui_cache: dict[str, str] = {}
        self._vendor_lookup_tasks: dict[str, asyncio.Task] = {}
        self._vendor_lookup_semaphore = asyncio.Semaphore(8)
        self._vendor_api_lock = asyncio.Lock()
        self._last_api_call = 0.0
        self.vendor_update_callback = None
        self._vendors_updated = False
        self._vendor_update_task: Optional[asyncio.Task] = None
        self._ble_stuck = False

    async def close(self) -> None:
        """Cancel background vendor lookups during daemon shutdown."""
        tasks = list(self._vendor_lookup_tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._vendor_lookup_tasks.clear()

    def scan_health(self) -> dict:
        """Expose process-independent scan-source coverage for health probes."""
        proxy = self.proxies.coverage_status()
        if self.local_scan:
            status = "available"
        else:
            status = proxy["status"]
        return {
            "status": status,
            "local_scan_enabled": self.local_scan,
            "proxy": proxy,
        }

    def _is_vendor_db_fresh(self) -> bool:
        """Check if the cached vendor DB exists and is less than 7 days old."""
        cache_path = BaseMacLookup.cache_path if HAS_MAC_LOOKUP else None
        if not cache_path or not os.path.exists(cache_path):
            return False
        age_days = (time.time() - os.path.getmtime(cache_path)) / 86400
        return age_days < VENDOR_DB_MAX_AGE_DAYS

    def _start_vendor_db_update(self) -> None:
        """Kick off a background vendor DB update (never blocks scanning)."""
        if self._vendors_updated or not HAS_MAC_LOOKUP:
            return
        if self._vendor_update_task and not self._vendor_update_task.done():
            return

        if self._is_vendor_db_fresh():
            logger.info("MAC vendor database is up to date (cached)")
            self._vendors_updated = True
            return

        self._vendor_update_task = asyncio.create_task(self._update_vendor_db())

    async def _update_vendor_db(self) -> None:
        """Download vendor database in the background with a timeout."""
        try:
            logger.info("Updating MAC vendor database...")

            def update_sync():
                mac_lookup = MacLookup()
                mac_lookup.update_vendors()

            await asyncio.wait_for(
                asyncio.to_thread(update_sync),
                timeout=VENDOR_DB_UPDATE_TIMEOUT,
            )
            self._vendors_updated = True
            logger.info("MAC vendor database updated")
        except asyncio.TimeoutError:
            logger.warning(
                f"MAC vendor database update timed out ({VENDOR_DB_UPDATE_TIMEOUT}s), "
                "using cached/bundled data"
            )
            self._vendors_updated = True
        except Exception as e:
            logger.warning(f"Could not update vendor database: {e}")
            self._vendors_updated = True

    def _is_randomized_mac(self, mac: str) -> bool:
        """Check if MAC address is locally administered (randomized).

        The second-least-significant bit of the first byte indicates
        locally administered addresses (randomized for privacy).

        Returns False for macOS UUID-format addresses since the
        bit-checking logic is not applicable to UUIDs.
        """
        if is_macos_uuid(mac):
            return False
        try:
            first_byte = int(mac.split(":")[0], 16)
            return bool(first_byte & 0x02)  # Check bit 1
        except (ValueError, IndexError):
            return False

    def _unknown_oui_cached(self, oui: str) -> bool:
        """Return whether an OUI has a live, confirmed-not-found cache entry."""
        oui = oui.upper()
        expires_at = self._vendor_not_found_cache.get(oui)
        if expires_at is None:
            return False
        if expires_at <= time.monotonic():
            self._vendor_not_found_cache.pop(oui, None)
            return False
        return True

    def _cache_unknown_oui(self, oui: str) -> None:
        """Cache a confirmed API 404 with a bounded TTL (never transient errors)."""
        oui = oui.upper()
        now = time.monotonic()
        expired = [
            key for key, expires_at in self._vendor_not_found_cache.items()
            if expires_at <= now
        ]
        for key in expired:
            self._vendor_not_found_cache.pop(key, None)

        if (
            oui not in self._vendor_not_found_cache
            and len(self._vendor_not_found_cache) >= VENDOR_NOT_FOUND_CACHE_MAX
        ):
            # Dicts preserve insertion order; evict the oldest entry to bound memory.
            oldest = next(iter(self._vendor_not_found_cache))
            self._vendor_not_found_cache.pop(oldest, None)

        self._vendor_not_found_cache[oui] = now + VENDOR_NOT_FOUND_TTL_SECONDS

    def _schedule_vendor_lookup(self, mac: str) -> None:
        """Enrich vendor metadata asynchronously so scans never wait on the API."""
        if is_macos_uuid(mac) or self._is_randomized_mac(mac):
            return
        oui = mac[:8].upper()
        if self._vendor_cache.get(mac) or self._vendor_oui_cache.get(oui):
            return
        if self._unknown_oui_cached(oui):
            return
        current = self._vendor_lookup_tasks.get(mac)
        if current and not current.done():
            return
        if len(self._vendor_lookup_tasks) >= 256:
            return

        async def enrich() -> None:
            async with self._vendor_lookup_semaphore:
                vendor = await self._get_vendor(mac)
                if vendor:
                    self._vendor_cache[mac] = vendor
                    self._vendor_oui_cache[oui] = vendor
                    if self.vendor_update_callback:
                        try:
                            await self.vendor_update_callback(mac, vendor)
                        except Exception as exc:
                            logger.debug("Could not persist vendor enrichment for %s: %s", mac, exc)

        task = asyncio.create_task(enrich())
        self._vendor_lookup_tasks[mac] = task

        def finished(done: asyncio.Task, key: str = mac) -> None:
            if self._vendor_lookup_tasks.get(key) is done:
                self._vendor_lookup_tasks.pop(key, None)
            try:
                done.result()
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.debug("Background vendor lookup failed for %s: %s", key, exc)

        task.add_done_callback(finished)

    async def _get_vendor(self, mac: str) -> Optional[str]:
        """Look up vendor from MAC address OUI."""
        # macOS UUIDs have no OUI - skip vendor lookup
        if is_macos_uuid(mac):
            return None

        # Skip randomized MACs - they won't have vendors
        if self._is_randomized_mac(mac):
            return None

        # Check cache first - only return if we have a successful lookup
        if mac in self._vendor_cache and self._vendor_cache[mac] is not None:
            return self._vendor_cache[mac]

        oui = mac[:8].upper()
        cached_oui_vendor = self._vendor_oui_cache.get(oui)
        if cached_oui_vendor:
            self._vendor_cache[mac] = cached_oui_vendor
            return cached_oui_vendor
        vendor = None

        # Try local database first
        if HAS_MAC_LOOKUP:
            try:
                if self._mac_lookup is None:
                    self._start_vendor_db_update()
                    self._mac_lookup = AsyncMacLookup()

                vendor = await self._mac_lookup.lookup(mac)
            except Exception:
                pass  # Fall through to online API

        # Avoid repeating confirmed online 404s for every device sharing an OUI.
        # Local database lookup still runs first so a newly updated DB can resolve it.
        if vendor is None:
            if self._unknown_oui_cached(oui):
                return None
            vendor = await self._get_vendor_online(mac)

        if vendor:
            self._vendor_cache[mac] = vendor
            self._vendor_oui_cache[oui] = vendor
            self._vendor_not_found_cache.pop(oui, None)

        return vendor

    async def _get_vendor_online(self, mac: str) -> Optional[str]:
        """Look up vendor using MACVendors.com API.

        Only sends the OUI (first 3 bytes) to protect privacy.
        """
        # Extract OUI (first 3 bytes / 6 hex chars) for privacy
        oui = mac[:8].upper()  # e.g., "AA:BB:CC"

        # Serialize vendor API requests: the rate limit is global to this scanner.
        async with self._vendor_api_lock:
            cached = self._vendor_oui_cache.get(oui)
            if cached:
                return cached
            if self._unknown_oui_cached(oui):
                return None
            loop = asyncio.get_running_loop()
            elapsed = loop.time() - self._last_api_call
            if self._last_api_call and elapsed < 1.0:
                await asyncio.sleep(1.0 - elapsed)
            self._last_api_call = loop.time()

            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(
                        f"{MACVENDORS_API_URL}{oui}",
                        timeout=aiohttp.ClientTimeout(total=5)
                    ) as response:
                        if response.status == 200:
                            vendor = (await response.text()).strip()
                            if vendor:
                                self._vendor_oui_cache[oui] = vendor
                            return vendor or None
                        elif response.status == 404:
                            self._cache_unknown_oui(oui)
                            return None  # Confirmed unknown OUI; transient failures are not cached.
                        elif response.status == 429:
                            logger.debug("Vendor API rate limited")
                            return None
                        else:
                            return None
            except asyncio.TimeoutError:
                logger.debug(f"Vendor API timeout for {oui}")
                return None
            except Exception as e:
                logger.debug(f"Vendor API error for {oui}: {e}")
                return None

    def _rfkill_toggle(self) -> bool:
        """Toggle Bluetooth via sysfs rfkill (no binary/fork needed).

        Writing to sysfs is a simple file write — works even when FDs
        are nearly exhausted, unlike subprocess.run which needs to fork.
        """
        try:
            with open(RFKILL_SYSFS, "w") as f:
                f.write("1")  # soft-block
            time.sleep(2)
            with open(RFKILL_SYSFS, "w") as f:
                f.write("0")  # unblock
            time.sleep(3)
            logger.info("Bluetooth adapter reset via sysfs rfkill")
            return True
        except Exception as e:
            logger.error(f"sysfs rfkill toggle failed: {e}")
            return False

    def _recover_and_exit(self) -> None:
        """Reset Bluetooth adapter and exit for a clean restart.

        Why exit? Each failed BleakScanner.discover() leaks D-Bus file
        descriptors that can't be reclaimed without a new process.
        rfkill clears BlueZ state; exit clears leaked FDs.

        Crash-loop prevention: if uptime < 3 min, the previous restart
        didn't help — sleep 5 min instead of exiting again.
        """
        uptime = time.monotonic() - _PROCESS_START

        if uptime < _MIN_UPTIME_FOR_EXIT:
            logger.warning(
                f"BLE stuck right after start (uptime {uptime:.0f}s). "
                f"Sleeping {_BACKOFF_SLEEP}s before retrying."
            )
            self._ble_stuck = False
            time.sleep(_BACKOFF_SLEEP)
            return

        logger.critical(
            "BLE adapter stuck (InProgress). "
            "Toggling rfkill and exiting for fresh D-Bus connections."
        )
        self._rfkill_toggle()
        os._exit(0)

    async def scan_ble(self, duration: float = SCAN_DURATION) -> list[ScannedDevice]:
        """Perform a Bluetooth LE scan."""
        devices: list[ScannedDevice] = []

        if self._ble_stuck:
            self._recover_and_exit()

        try:
            kwargs = {
                "timeout": duration,
                "return_adv": True,
            }
            if self.adapter:
                kwargs["adapter"] = self.adapter

            # Wrap in wait_for as a hard deadline — bleak's timeout parameter
            # only controls the scan window duration, not the underlying D-Bus
            # call which can block indefinitely if the adapter is busy.
            discovered = await asyncio.wait_for(
                BleakScanner.discover(**kwargs),
                timeout=duration + 10,
            )

            for device, adv_data in discovered.values():
                mac = device.address
                vendor = self._vendor_cache.get(mac)
                self._schedule_vendor_lookup(mac)

                service_uuids = list(adv_data.service_uuids) if adv_data.service_uuids else []

                devices.append(ScannedDevice(
                    mac=mac,
                    name=device.name or adv_data.local_name,
                    rssi=adv_data.rssi,
                    vendor=vendor,
                    service_uuids=service_uuids,
                    bt_type="ble",
                ))

            logger.debug(f"BLE scan: found {len(devices)} devices")

        except asyncio.TimeoutError:
            logger.warning("BLE scan timed out (adapter may be busy)")
        except Exception as e:
            logger.error(f"BLE scan error: {e}")
            if "InProgress" in str(e):
                self._ble_stuck = True

        return devices

    async def scan_classic(self, duration: int = 8) -> list[ScannedDevice]:
        """Perform a classic Bluetooth inquiry scan using hcitool.

        Duration is in 1.28 second units (8 = ~10 seconds).
        """
        devices: list[ScannedDevice] = []

        try:
            # Use hcitool for classic Bluetooth inquiry
            adapter_arg = ["-i", self.classic_adapter] if self.classic_adapter else []

            # Run inquiry scan
            proc = await asyncio.create_subprocess_exec(
                "hcitool", *adapter_arg, "inq", "--length", str(duration),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=duration * 1.28 + 5  # Wait for scan + buffer
            )

            if proc.returncode != 0:
                error_msg = stderr.decode().strip() if stderr else "Unknown error"
                # Don't log error if it's just "Device not configured" - adapter might not support inquiry
                if "not configured" not in error_msg.lower():
                    logger.debug(f"Classic scan unavailable: {error_msg}")
                return devices

            # Parse hcitool output
            # Format: "	XX:XX:XX:XX:XX:XX	clock offset: 0x1234	class: 0x123456"
            output = stdout.decode()
            for line in output.strip().split("\n"):
                if not line.strip() or line.startswith("Inquiring"):
                    continue

                # Parse MAC address and device class
                match = re.search(
                    r'([0-9A-Fa-f:]{17})\s+clock offset:.*class:\s*0x([0-9A-Fa-f]+)',
                    line
                )
                if match:
                    mac = match.group(1).upper()
                    device_class = int(match.group(2), 16)

                    # Try to get device name (separate call)
                    name = await self._get_classic_device_name(mac, adapter_arg)
                    vendor = self._vendor_cache.get(mac)
                    self._schedule_vendor_lookup(mac)

                    devices.append(ScannedDevice(
                        mac=mac,
                        name=name,
                        rssi=-60,  # hcitool doesn't provide RSSI, use placeholder
                        vendor=vendor,
                        service_uuids=[],
                        bt_type="classic",
                        device_class=device_class,
                    ))

            logger.debug(f"Classic scan: found {len(devices)} devices")

        except asyncio.TimeoutError:
            logger.debug("Classic scan timed out")
        except FileNotFoundError:
            logger.debug("hcitool not found - classic Bluetooth scanning unavailable")
        except Exception as e:
            logger.debug(f"Classic scan error: {e}")

        return devices

    async def _get_classic_device_name(
        self, mac: str, adapter_arg: list[str]
    ) -> Optional[str]:
        """Get the friendly name of a classic Bluetooth device."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "hcitool", *adapter_arg, "name", mac,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            name = stdout.decode().strip()
            return name if name else None
        except Exception:
            return None

    async def scan(self, duration: float = SCAN_DURATION) -> list[ScannedDevice]:
        """Perform both BLE and classic Bluetooth scans.

        When a dedicated classic adapter is configured, scans run concurrently
        since they use separate hardware with no contention. Otherwise, scans
        run sequentially (BLE first, then classic) to avoid locking the shared
        adapter in INQUIRY mode which blocks BLE discovery via D-Bus.

        See: https://github.com/dannymcc/bluehood/issues/30
        """
        ble_devices: list[ScannedDevice] = []
        classic_devices: list[ScannedDevice] = []

        if not self.local_scan:
            pass  # Proxy-only mode
        elif self._use_dual_adapter:
            # Separate adapters — safe to run concurrently
            ble_task = asyncio.create_task(self.scan_ble(duration))
            classic_task = asyncio.create_task(self.scan_classic())

            results = await asyncio.gather(
                ble_task, classic_task, return_exceptions=True
            )

            if isinstance(results[0], Exception):
                logger.error(f"BLE scan failed: {results[0]}")
            else:
                ble_devices = results[0]

            if isinstance(results[1], Exception):
                logger.debug(f"Classic scan failed: {results[1]}")
            else:
                classic_devices = results[1]
        else:
            # Same adapter — run sequentially to avoid contention
            try:
                ble_devices = await self.scan_ble(duration)
            except Exception as e:
                logger.error(f"BLE scan failed: {e}")

            try:
                classic_devices = await self.scan_classic()
            except Exception as e:
                logger.debug(f"Classic scan failed: {e}")

        proxy_devices = await self._drain_proxies()

        # Merge results, preferring BLE data if device seen in both
        by_mac: dict[str, ScannedDevice] = {}

        for device in ble_devices:
            by_mac[device.mac.upper()] = device

        # Proxy sightings of a device the local adapter also heard are folded
        # into one sighting, keeping the strongest signal and all identifiers
        for device in proxy_devices:
            existing = by_mac.get(device.mac.upper())
            if existing is None:
                by_mac[device.mac.upper()] = device
                continue
            existing.rssi = max(existing.rssi, device.rssi)
            existing.name = existing.name or device.name
            existing.vendor = existing.vendor or device.vendor
            for uuid in device.service_uuids:
                if uuid not in existing.service_uuids:
                    existing.service_uuids.append(uuid)

        for device in classic_devices:
            existing = by_mac.get(device.mac.upper())
            if existing is None:
                by_mac[device.mac.upper()] = device
                continue
            # Keep BLE/proxy signal data, but do not discard classic-only metadata.
            existing.name = existing.name or device.name
            existing.vendor = existing.vendor or device.vendor
            existing.device_class = existing.device_class or device.device_class

        devices = list(by_mac.values())

        summary = f"{len(ble_devices)} BLE + {len(classic_devices)} classic"
        if self.proxies.enabled:
            summary += (
                f" + {len(proxy_devices)} via ESPHome proxies "
                f"({self.proxies.connected_count}/{len(self.proxies.proxies)} connected)"
            )
        logger.info(f"Scan complete: {summary} = {len(devices)} unique devices")

        return devices

    async def _drain_proxies(self) -> list[ScannedDevice]:
        """Collect devices heard by ESPHome proxies since the last scan."""
        devices: list[ScannedDevice] = []
        advertisements = self.proxies.drain()
        for adv in advertisements:
            devices.append(ScannedDevice(
                mac=adv.mac,
                name=adv.name,
                rssi=adv.rssi,
                vendor=self._vendor_cache.get(adv.mac),
                service_uuids=adv.service_uuids,
                bt_type="ble",
            ))
            self._schedule_vendor_lookup(adv.mac)
        return devices

    async def scan_continuous(
        self,
        callback: Callable[[ScannedDevice], None],
        interval: float = 10.0
    ) -> None:
        """Continuously scan and call callback for each device found."""
        while True:
            devices = await self.scan()
            for device in devices:
                callback(device)
            await asyncio.sleep(interval)
