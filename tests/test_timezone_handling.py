"""Regression tests for UTC migration and local-time presentation."""

import asyncio
import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import aiosqlite

import bluehood.db as db_module


class TimestampMigrationTests(unittest.IsolatedAsyncioTestCase):
    @asynccontextmanager
    async def _database(self):
        db = await aiosqlite.connect(":memory:")
        try:
            await db.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE devices (first_seen TEXT, last_seen TEXT, writer_nonce TEXT);
                CREATE TABLE sightings (
                    timestamp TEXT, mac TEXT, rssi INTEGER, writer_nonce TEXT
                );
                """
            )
            yield db
        finally:
            await db.close()

    async def test_existing_data_requires_explicit_legacy_timezone(self):
        async with self._database() as db:
            await db.execute(
                "INSERT INTO devices (first_seen, last_seen) VALUES (?, ?)",
                ("2026-01-15T12:00:00", "2026-01-15T13:00:00"),
            )
            await db.execute(
                "INSERT INTO sightings (timestamp, mac, rssi) VALUES (?, ?, ?)",
                ("2026-01-15T12:30:00", "AA:BB:CC:DD:EE:FF", -50),
            )
            await db.commit()

            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "BLUEHOOD_LEGACY_TIMEZONE"):
                    await db_module._migrate_timestamps_to_utc(db)

            async with db.execute("SELECT first_seen FROM devices") as cursor:
                self.assertEqual((await cursor.fetchone())[0], "2026-01-15T12:00:00")
            async with db.execute(
                "SELECT value FROM settings WHERE key = 'timestamps_utc'"
            ) as cursor:
                self.assertIsNone(await cursor.fetchone())

    async def test_migration_uses_explicit_zone_not_current_host_zone(self):
        async with await self._database() as db:
            await db.execute(
                "INSERT INTO devices (first_seen, last_seen) VALUES (?, ?)",
                ("2026-01-15T12:00:00", "2026-01-15T13:00:00"),
            )
            await db.execute(
                "INSERT INTO sightings (timestamp, mac, rssi) VALUES (?, ?, ?)",
                ("2026-01-15T12:30:00", "AA:BB:CC:DD:EE:FF", -50),
            )
            await db.commit()

            with patch.dict(
                os.environ,
                {"TZ": "UTC", "BLUEHOOD_LEGACY_TIMEZONE": "Asia/Karachi"},
            ):
                await db_module._migrate_timestamps_to_utc(db)
                self.assertEqual(os.environ["TZ"], "UTC")

            async with db.execute(
                "SELECT first_seen, last_seen FROM devices"
            ) as cursor:
                first_seen, last_seen = await cursor.fetchone()
            async with db.execute("SELECT timestamp FROM sightings") as cursor:
                sighting = (await cursor.fetchone())[0]

            self.assertEqual(datetime.fromisoformat(first_seen), datetime(2026, 1, 15, 7, 0))
            self.assertEqual(datetime.fromisoformat(last_seen), datetime(2026, 1, 15, 8, 0))
            self.assertEqual(datetime.fromisoformat(sighting), datetime(2026, 1, 15, 7, 30))

            async with db.execute(
                "SELECT value FROM settings WHERE key = 'timestamps_utc'"
            ) as cursor:
                self.assertEqual((await cursor.fetchone())[0], "1")

    async def test_migration_uses_historical_dst_offset(self):
        async with await self._database() as db:
            await db.execute(
                "INSERT INTO devices (first_seen, last_seen) VALUES (?, ?)",
                ("2026-07-15T12:00:00", "2026-01-15T12:00:00"),
            )
            await db.commit()

            with patch.dict(
                os.environ,
                {"TZ": "UTC", "BLUEHOOD_LEGACY_TIMEZONE": "America/New_York"},
            ):
                await db_module._migrate_timestamps_to_utc(db)

            async with db.execute(
                "SELECT first_seen, last_seen FROM devices"
            ) as cursor:
                summer, winter = await cursor.fetchone()

            self.assertEqual(datetime.fromisoformat(summer), datetime(2026, 7, 15, 16, 0))
            self.assertEqual(datetime.fromisoformat(winter), datetime(2026, 1, 15, 17, 0))

    async def test_empty_database_does_not_need_legacy_timezone(self):
        async with await self._database() as db:
            with patch.dict(os.environ, {}, clear=True):
                await db_module._migrate_timestamps_to_utc(db)

            async with db.execute(
                "SELECT value FROM settings WHERE key = 'timestamps_utc'"
            ) as cursor:
                self.assertEqual((await cursor.fetchone())[0], "1")


    async def test_dst_fold_ambiguity_aborts_before_any_conversion(self):
        async with self._database() as db:
            await db.execute(
                "INSERT INTO devices (first_seen, last_seen) VALUES (?, ?)",
                ("2026-11-01T01:30:00", "2026-11-01T01:45:00"),
            )
            await db.commit()

            with patch.dict(os.environ, {"BLUEHOOD_LEGACY_TIMEZONE": "America/New_York"}):
                with self.assertRaisesRegex(RuntimeError, "Ambiguous DST-fold"):
                    await db_module._migrate_timestamps_to_utc(db)

            async with db.execute("SELECT first_seen FROM devices") as cursor:
                self.assertEqual((await cursor.fetchone())[0], "2026-11-01T01:30:00")
            async with db.execute(
                "SELECT value FROM settings WHERE key = 'timestamps_utc'"
            ) as cursor:
                self.assertIsNone(await cursor.fetchone())

    async def test_dst_gap_aborts_before_any_conversion(self):
        async with self._database() as db:
            await db.execute(
                "INSERT INTO sightings (timestamp, mac, rssi) VALUES (?, ?, ?)",
                ("2026-03-08T02:30:00", "AA:BB:CC:DD:EE:FF", -50),
            )
            await db.commit()

            with patch.dict(os.environ, {"BLUEHOOD_LEGACY_TIMEZONE": "America/New_York"}):
                with self.assertRaisesRegex(RuntimeError, "Nonexistent local timestamp"):
                    await db_module._migrate_timestamps_to_utc(db)

            async with db.execute("SELECT timestamp FROM sightings") as cursor:
                self.assertEqual((await cursor.fetchone())[0], "2026-03-08T02:30:00")

    async def test_older_writer_cannot_write_after_utc_migration(self):
        async with self._database() as db:
            with patch.dict(os.environ, {}, clear=True):
                await db_module._migrate_timestamps_to_utc(db)

            with self.assertRaises(sqlite3.IntegrityError):
                await db.execute(
                    "INSERT INTO sightings (timestamp, mac, rssi) VALUES (?, ?, ?)",
                    ("2026-01-15T12:00:00", "AA:BB:CC:DD:EE:FF", -50),
                )

            await db.execute(
                "INSERT INTO devices (first_seen, last_seen, writer_nonce) VALUES (?, ?, ?)",
                ("2026-01-15T12:00:00", "2026-01-15T12:00:00", "writer-1"),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                await db.execute(
                    "UPDATE devices SET last_seen = ? WHERE rowid = 1",
                    ("2026-01-15T13:00:00",),
                )

            await db.execute(
                "UPDATE devices SET last_seen = ?, writer_nonce = ? WHERE rowid = 1",
                ("2026-01-15T13:00:00", "writer-2"),
            )
            await db.execute(
                "INSERT INTO sightings (timestamp, mac, rssi, writer_nonce) VALUES (?, ?, ?, ?)",
                ("2026-01-15T13:00:00", "AA:BB:CC:DD:EE:FF", -45, "writer-2"),
            )
            await db.commit()

    async def test_concurrent_migration_runs_convert_only_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "migration.db")
            async with aiosqlite.connect(path) as setup:
                await setup.executescript(
                    """
                    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                    CREATE TABLE devices (first_seen TEXT, last_seen TEXT, writer_nonce TEXT);
                    CREATE TABLE sightings (
                        timestamp TEXT, mac TEXT, rssi INTEGER, writer_nonce TEXT
                    );
                    INSERT INTO devices (first_seen, last_seen)
                    VALUES ('2026-01-15T12:00:00', '2026-01-15T13:00:00');
                    """
                )
                await setup.commit()

            async with aiosqlite.connect(path, timeout=10) as first:
                async with aiosqlite.connect(path, timeout=10) as second:
                    with patch.dict(os.environ, {"BLUEHOOD_LEGACY_TIMEZONE": "Asia/Karachi"}):
                        await asyncio.gather(
                            db_module._migrate_timestamps_to_utc(first),
                            db_module._migrate_timestamps_to_utc(second),
                        )
                    async with first.execute("SELECT first_seen FROM devices") as cursor:
                        converted = (await cursor.fetchone())[0]
                    self.assertEqual(
                        datetime.fromisoformat(converted), datetime(2026, 1, 15, 7, 0)
                    )


class UtcSearchBoundTests(unittest.TestCase):
    def test_search_bounds_require_explicit_timezone(self):
        self.assertEqual(
            db_module.parse_utc_bound("2026-01-15T12:00:00Z"),
            datetime(2026, 1, 15, 12, 0),
        )
        self.assertEqual(
            db_module.parse_utc_bound("2026-01-15T12:00:00+05:00"),
            datetime(2026, 1, 15, 7, 0),
        )
        with self.assertRaisesRegex(ValueError, "include Z or an explicit UTC offset"):
            db_module.parse_utc_bound("2026-01-15T12:00:00")


class LocalCalendarTests(unittest.IsolatedAsyncioTestCase):
    async def test_hourly_and_daily_buckets_use_local_time(self):
        if not hasattr(time, "tzset"):
            self.skipTest("requires POSIX time.tzset")

        old_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "Asia/Karachi"
            time.tzset()
            with tempfile.TemporaryDirectory() as directory:
                db_path = os.path.join(directory, "bluehood.db")
                with patch.object(db_module, "DB_PATH", db_path):
                    async with aiosqlite.connect(db_path) as db:
                        await db.execute(
                            "CREATE TABLE sightings (mac TEXT, timestamp TEXT, rssi INTEGER)"
                        )
                        base = datetime.now(timezone.utc).replace(
                            hour=10, minute=45, second=0, microsecond=0, tzinfo=None
                        )
                        await db.executemany(
                            "INSERT INTO sightings (mac, timestamp, rssi) VALUES (?, ?, ?)",
                            [
                                ("AA:BB:CC:00:00:01", base.isoformat(), -50),
                                ("AA:BB:CC:00:00:01", (base + timedelta(minutes=30)).isoformat(), -60),
                            ],
                        )
                        daily_utc = datetime.now(timezone.utc).replace(
                            hour=22, minute=30, second=0, microsecond=0, tzinfo=None
                        )
                        await db.execute(
                            "INSERT INTO sightings (mac, timestamp, rssi) VALUES (?, ?, ?)",
                            ("BB:CC:DD:00:00:02", daily_utc.isoformat(), -70),
                        )
                        await db.commit()

                    hourly = await db_module.get_hourly_distribution("AA:BB:CC:00:00:01")
                    self.assertEqual(hourly, {15: 1, 16: 1})

                    daily = await db_module.get_daily_distribution("BB:CC:DD:00:00:02")
                    expected_local = daily_utc.replace(tzinfo=timezone.utc).astimezone().weekday()
                    self.assertEqual(daily, {expected_local: 1})

                    timeline = await db_module.get_daily_sightings("BB:CC:DD:00:00:02")
                    expected_date = daily_utc.replace(tzinfo=timezone.utc).astimezone().date().isoformat()
                    self.assertEqual(timeline[0]["date"], expected_date)
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            time.tzset()

    async def test_export_and_rssi_timestamps_are_explicitly_utc(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "bluehood.db")
            with patch.object(db_module, "DB_PATH", db_path):
                async with aiosqlite.connect(db_path) as db:
                    await db.execute(
                        "CREATE TABLE sightings (mac TEXT, timestamp TEXT, rssi INTEGER)"
                    )
                    timestamp = datetime.now(timezone.utc).replace(
                        tzinfo=None, microsecond=0
                    ).isoformat()
                    await db.execute(
                        "INSERT INTO sightings (mac, timestamp, rssi) VALUES (?, ?, ?)",
                        ("AA:BB:CC:DD:EE:FF", timestamp, -55),
                    )
                    await db.commit()

                exported = await db_module.get_sightings_for_export(["AA:BB:CC:DD:EE:FF"])
                history = await db_module.get_rssi_history("AA:BB:CC:DD:EE:FF")

                self.assertTrue(exported[0]["timestamp"].endswith("Z"))
                self.assertTrue(history[0]["timestamp"].endswith("Z"))

    def test_local_midnight_uses_midnight_offset_on_dst_transition(self):
        if not hasattr(time, "tzset"):
            self.skipTest("requires POSIX time.tzset")

        class FrozenDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 11, 1, 12, 0, 0)

        old_tz = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "America/New_York"
            time.tzset()
            with patch.object(db_module, "datetime", FrozenDateTime):
                self.assertEqual(
                    db_module.local_midnight_utc(),
                    datetime(2026, 11, 1, 4, 0, 0),
                )
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            time.tzset()


if __name__ == "__main__":
    unittest.main()
