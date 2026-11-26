"""Regression test for the bleak API break found during real-device testing:

bleak >=0.21 (installed here: 3.1.0) stopped putting `.rssi` and `.metadata`
on BLEDevice -- BleakScanner.discover() must be called with return_adv=True
to get that data back, as {address: (BLEDevice, AdvertisementData)} instead
of a plain list of BLEDevice. The old code assumed the pre-0.21 shape and
crashed with "'BLEDevice' object has no attribute 'rssi'" against a real
scan.
"""
import asyncio
from types import SimpleNamespace

import pytest

from fluoridex.discovery.scanner import BleakScanner


class _FakeBLEDevice:
    def __init__(self, name):
        self.name = name


class _FakeAdvertisementData:
    def __init__(self, rssi, service_uuids, manufacturer_data):
        self.rssi = rssi
        self.service_uuids = service_uuids
        self.manufacturer_data = manufacturer_data


def test_scan_handles_the_return_adv_shape(monkeypatch):
    fake_result = {
        "F4:7D:EF:14:85:5F": (
            _FakeBLEDevice("Galaxy S10"),
            _FakeAdvertisementData(rssi=-62, service_uuids=["1800", "1801"], manufacturer_data={0x0075: b"\x01"}),
        ),
    }

    async def fake_discover(*, timeout, return_adv, **kwargs):
        assert return_adv is True  # the actual fix: must ask for advertisement data
        return fake_result

    monkeypatch.setattr("bleak.BleakScanner.discover", fake_discover)

    scanner = BleakScanner()
    scanner._bleak_available = True
    devices = asyncio.run(scanner.scan(duration=1.0))

    assert len(devices) == 1
    dev = devices[0]
    assert dev.address == "F4:7D:EF:14:85:5F"
    assert dev.name == "Galaxy S10"
    assert dev.rssi == -62
    assert dev.uuids == ["1800", "1801"]
    assert dev.manufacturer_id == 0x0075


def test_scan_tolerates_missing_advertisement_fields(monkeypatch):
    fake_result = {
        "AA:BB:CC:DD:EE:FF": (
            _FakeBLEDevice(None),
            _FakeAdvertisementData(rssi=None, service_uuids=[], manufacturer_data={}),
        ),
    }

    async def fake_discover(*, timeout, return_adv, **kwargs):
        return fake_result

    monkeypatch.setattr("bleak.BleakScanner.discover", fake_discover)

    scanner = BleakScanner()
    scanner._bleak_available = True
    devices = asyncio.run(scanner.scan(duration=1.0))

    assert devices[0].name == "Unknown"
    assert devices[0].rssi is None
    assert devices[0].manufacturer_id is None
