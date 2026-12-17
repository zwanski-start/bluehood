"""Regression tests for proxy scan coverage and non-blocking enrichment."""

import asyncio
import json
import time
import unittest
from unittest.mock import AsyncMock

from aiohttp.test_utils import make_mocked_request

from bluehood.esphome_proxy import (
    ESPHomeProxyManager,
    ProxyAdvertisement,
    ProxyConfig,
    _SILENT_WARNING_AFTER,
)
from bluehood.scanner import BluetoothScanner, ScannedDevice
from bluehood.webapp.server import WebServer


class ProxyCoverageTests(unittest.TestCase):
    def test_coverage_transitions_from_pending_to_available_to_degraded(self):
        proxy = ProxyConfig(host="proxy.local")
        manager = ESPHomeProxyManager([proxy])
        manager._running = True
        manager._connected.add(proxy.label)
        manager._connected_since[proxy.label] = time.monotonic()

        self.assertEqual(manager.coverage_status()["status"], "pending")

        manager._last_advertisement_at[proxy.label] = time.monotonic()
        self.assertEqual(manager.coverage_status()["status"], "available")

        manager._last_advertisement_at[proxy.label] = (
            time.monotonic() - _SILENT_WARNING_AFTER - 1
        )
        self.assertEqual(manager.coverage_status()["status"], "degraded")

        manager._connected.clear()
        self.assertEqual(manager.coverage_status()["status"], "unavailable")

    def test_proxy_only_scanner_reports_coverage_separately(self):
        proxy = ProxyConfig(host="proxy.local")
        scanner = BluetoothScanner(local_scan=False, proxies=[proxy])
        manager = scanner.proxies
        manager._running = True
        manager._connected.add(proxy.label)
        manager._connected_since[proxy.label] = time.monotonic()
        self.assertEqual(scanner.scan_health()["status"], "pending")

        manager._last_advertisement_at[proxy.label] = time.monotonic()
        self.assertEqual(scanner.scan_health()["status"], "available")


class ScannerMergeAndEnrichmentTests(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_drain_does_not_wait_for_vendor_lookup(self):
        mac = "00:11:22:33:44:55"

        class FakeProxySource:
            def drain(self):
                return [ProxyAdvertisement(mac=mac, rssi=-50, name="Proxy device")]

        scanner = BluetoothScanner(local_scan=False)
        scanner.proxies = FakeProxySource()

        async def slow_lookup(_mac):
            await asyncio.sleep(1)
            return "Example Vendor"

        scanner._get_vendor = AsyncMock(side_effect=slow_lookup)
        started = time.monotonic()
        devices = await asyncio.wait_for(scanner._drain_proxies(), timeout=0.2)

        self.assertLess(time.monotonic() - started, 0.2)
        self.assertEqual(len(devices), 1)
        self.assertIsNone(devices[0].vendor)
        self.assertIn(mac, scanner._vendor_lookup_tasks)
        await scanner.close()

    async def test_background_vendor_result_is_cached_for_later_scans(self):
        mac = "00:11:22:33:44:66"

        class FakeProxySource:
            def drain(self):
                return [ProxyAdvertisement(mac=mac, rssi=-50)]

        scanner = BluetoothScanner(local_scan=False)
        scanner.proxies = FakeProxySource()
        scanner._get_vendor = AsyncMock(return_value="Example Vendor")
        scanner.vendor_update_callback = AsyncMock()

        first = await scanner._drain_proxies()
        self.assertIsNone(first[0].vendor)
        await asyncio.gather(*list(scanner._vendor_lookup_tasks.values()))

        scanner.proxies = FakeProxySource()
        second = await scanner._drain_proxies()
        self.assertEqual(second[0].vendor, "Example Vendor")
        scanner.vendor_update_callback.assert_awaited_once_with(mac, "Example Vendor")
        await scanner.close()

    async def test_classic_metadata_is_merged_into_proxy_ble_record(self):
        mac = "00:11:22:33:44:77"
        scanner = BluetoothScanner(local_scan=True)
        ble = ScannedDevice(
            mac=mac,
            name=None,
            rssi=-72,
            service_uuids=["0000180d-0000-1000-8000-00805f9b34fb"],
            bt_type="ble",
        )
        proxy = ScannedDevice(
            mac=mac,
            name="Proxy name",
            rssi=-48,
            service_uuids=["0000180f-0000-1000-8000-00805f9b34fb"],
            bt_type="ble",
        )
        classic = ScannedDevice(
            mac=mac,
            name="Classic name",
            rssi=-60,
            bt_type="classic",
            device_class=0x040414,
        )
        scanner.scan_ble = AsyncMock(return_value=[ble])
        scanner.scan_classic = AsyncMock(return_value=[classic])
        scanner._drain_proxies = AsyncMock(return_value=[proxy])

        devices = await scanner.scan()

        self.assertEqual(len(devices), 1)
        merged = devices[0]
        self.assertEqual(merged.name, "Proxy name")
        self.assertEqual(merged.device_class, classic.device_class)
        self.assertEqual(merged.rssi, -48)
        self.assertEqual(merged.bt_type, "ble")
        self.assertEqual(len(merged.service_uuids), 2)
        await scanner.close()


class HealthEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def test_liveness_stays_ok_while_coverage_probe_reports_degraded(self):
        server = WebServer(scan_health_provider=lambda: {"status": "degraded"})
        request = make_mocked_request("GET", "/api/health")
        liveness = await server.api_health(request)
        self.assertEqual(liveness.status, 200)
        self.assertEqual(json.loads(liveness.text)["status"], "ok")
        self.assertEqual(
            json.loads(liveness.text)["scan_coverage"]["status"], "degraded"
        )

        coverage_request = make_mocked_request("GET", "/api/health/coverage")
        coverage = await server.api_health_coverage(coverage_request)
        self.assertEqual(coverage.status, 503)


if __name__ == "__main__":
    unittest.main()
