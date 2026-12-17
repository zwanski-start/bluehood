"""Regression tests for negative MAC-vendor lookup caching."""

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import bluehood.scanner as scanner_module


class FakeResponse:
    def __init__(self, status: int):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeSession:
    def __init__(self, status: int):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    def get(self, *args, **kwargs):
        return FakeResponse(self.status)


class TimeoutRequest:
    async def __aenter__(self):
        raise asyncio.TimeoutError()

    async def __aexit__(self, exc_type, exc, tb):
        return False


class TimeoutSession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    def get(self, *args, **kwargs):
        return TimeoutRequest()


class VendorLookupCacheTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.scanner = scanner_module.BluetoothScanner(local_scan=False)

    async def test_confirmed_404_is_cached_by_oui(self):
        with patch.object(
            scanner_module.aiohttp, "ClientSession", return_value=FakeSession(404)
        ):
            self.assertIsNone(
                await self.scanner._get_vendor_online("00:bb:cc:33:44:55")
            )

        self.assertTrue(self.scanner._unknown_oui_cached("00:BB:CC"))

        with patch.object(scanner_module, "HAS_MAC_LOOKUP", False):
            with patch.object(
                self.scanner, "_get_vendor_online", new_callable=AsyncMock
            ) as lookup:
                self.assertIsNone(
                    await self.scanner._get_vendor("00:bb:cc:AA:BB:CC")
                )
                lookup.assert_not_awaited()

    async def test_rate_limit_is_not_cached(self):
        with patch.object(
            scanner_module.aiohttp, "ClientSession", return_value=FakeSession(429)
        ):
            self.assertIsNone(
                await self.scanner._get_vendor_online("00:11:22:33:44:55")
            )

        self.assertFalse(self.scanner._unknown_oui_cached("00:11:22"))

    async def test_timeout_is_not_cached(self):
        with patch.object(
            scanner_module.aiohttp, "ClientSession", return_value=TimeoutSession()
        ):
            self.assertIsNone(
                await self.scanner._get_vendor_online("00:11:22:33:44:55")
            )

        self.assertFalse(self.scanner._unknown_oui_cached("00:11:22"))

    def test_negative_cache_expires(self):
        with patch.object(scanner_module.time, "monotonic", return_value=100.0):
            self.scanner._cache_unknown_oui("00:11:22")
            self.assertTrue(self.scanner._unknown_oui_cached("00:11:22"))

        expired_at = 100.0 + scanner_module.VENDOR_NOT_FOUND_TTL_SECONDS + 1
        with patch.object(scanner_module.time, "monotonic", return_value=expired_at):
            self.assertFalse(self.scanner._unknown_oui_cached("00:11:22"))

    def test_negative_cache_has_a_hard_size_bound(self):
        with patch.object(scanner_module.time, "monotonic", return_value=100.0):
            for value in range(scanner_module.VENDOR_NOT_FOUND_CACHE_MAX + 1):
                self.scanner._cache_unknown_oui(f"{value:02X}:11:22")

        self.assertEqual(
            len(self.scanner._vendor_not_found_cache),
            scanner_module.VENDOR_NOT_FOUND_CACHE_MAX,
        )


if __name__ == "__main__":
    unittest.main()
