"""Bluetooth device discovery using BlueZ D-Bus and HCI tools.

Supports both BR/EDR (Classic) and BLE scanning. Falls back to
command-line tools (hcitool, bluetoothctl) when D-Bus is unavailable.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

log = logging.getLogger(__name__)


@dataclass
class BluetoothDevice:
    address: str
    name: str = "Unknown"
    address_type: str = "unknown"  # "public", "random"
    device_type: str = "unknown"  # "BR/EDR", "BLE", "Dual"
    rssi: int | None = None
    manufacturer: str = ""
    manufacturer_id: int | None = None
    uuids: list[str] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    characteristics: list[dict] = field(default_factory=list)
    raw_data: dict = field(default_factory=dict)
    discovered_at: str = ""

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "name": self.name,
            "address_type": self.address_type,
            "device_type": self.device_type,
            "rssi": self.rssi,
            "manufacturer": self.manufacturer,
            "manufacturer_id": self.manufacturer_id,
            "uuids": self.uuids,
            "services": self.services,
            "characteristics": self.characteristics,
            "discovered_at": self.discovered_at,
        }


# ---------------------------------------------------------------------------
# OUI / Manufacturer lookup (top entries)
# ---------------------------------------------------------------------------

_OUI_PREFIX: dict[str, str] = {
    "00:1A:7D": "Google",
    "F8:0F:F9": "Google",
    "58:CB:52": "Google",
    "A4:77:33": "Google",
    "AC:37:43": "Samsung",
    "00:26:37": "Samsung",
    "78:47:1D": "Samsung",
    "B4:F1:DA": "Samsung",
    "84:11:9E": "Samsung",
    "50:01:BB": "Samsung",
    "C0:1A:DA": "Xiaomi",
    "64:CE:85": "Xiaomi",
    "9C:28:F7": "Xiaomi",
    "80:AD:16": "Xiaomi",
    "B4:F7:A1": "OnePlus",
    "94:65:2D": "OnePlus",
    "2C:DB:07": "Huawei",
    "48:DB:50": "Huawei",
    "88:66:A5": "Huawei",
    "F0:D7:AA": "Motorola",
    "00:1C:62": "LG",
    "CC:FA:00": "LG",
    "40:4E:36": "Sony",
    "04:5D:4B": "Sony",
    "00:25:00": "Apple",
    "F0:18:98": "Apple",
    "D0:A6:37": "Apple",
}


def lookup_manufacturer(mac: str) -> str:
    """Look up manufacturer from MAC OUI prefix."""
    prefix = mac.upper()[:8]
    return _OUI_PREFIX.get(prefix, "")


# ---------------------------------------------------------------------------
# CLI-based scanning (works without D-Bus / bleak)
# ---------------------------------------------------------------------------

class CLIScanner:
    """Bluetooth scanner using command-line tools."""

    def __init__(self, interface: str = "hci0"):
        self.interface = interface

    def _run(self, cmd: list[str], timeout: int = 15) -> tuple[str, str, int]:
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
            )
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return "", "timeout", 1
        except FileNotFoundError:
            return "", f"{cmd[0]} not found", 127

    def check_interface(self) -> bool:
        """Check that the Bluetooth interface is up."""
        out, _, rc = self._run(["hciconfig", self.interface])
        if rc != 0:
            log.warning("Interface %s not available", self.interface)
            return False
        return "UP RUNNING" in out

    def scan_bredr(self, duration: int = 8) -> list[BluetoothDevice]:
        """Scan for BR/EDR (Classic Bluetooth) devices."""
        devices: list[BluetoothDevice] = []

        # Try bluetoothctl first
        if shutil.which("bluetoothctl"):
            out, _, rc = self._run(
                ["bluetoothctl", "--timeout", str(duration), "scan", "on"],
                timeout=duration + 5,
            )
            # Also get device list
            out2, _, _ = self._run(["bluetoothctl", "devices"])
            for line in out2.splitlines():
                m = re.match(r"Device\s+([0-9A-Fa-f:]{17})\s+(.*)", line)
                if m:
                    addr, name = m.group(1), m.group(2)
                    dev = BluetoothDevice(
                        address=addr,
                        name=name if name else "Unknown",
                        device_type="BR/EDR",
                        manufacturer=lookup_manufacturer(addr),
                        discovered_at=datetime.now(timezone.utc).isoformat(),
                    )
                    devices.append(dev)
            return devices

        # Fallback: hcitool
        if shutil.which("hcitool"):
            out, _, rc = self._run(
                ["hcitool", "-i", self.interface, "scan", "--length", str(duration)],
                timeout=duration + 10,
            )
            for line in out.splitlines():
                m = re.match(r"\s+([0-9A-Fa-f:]{17})\s+(.*)", line)
                if m:
                    addr, name = m.group(1), m.group(2)
                    dev = BluetoothDevice(
                        address=addr,
                        name=name.strip() if name.strip() else "Unknown",
                        device_type="BR/EDR",
                        manufacturer=lookup_manufacturer(addr),
                        discovered_at=datetime.now(timezone.utc).isoformat(),
                    )
                    devices.append(dev)

        return devices

    def scan_ble(self, duration: int = 8) -> list[BluetoothDevice]:
        """Scan for BLE devices."""
        devices: list[BluetoothDevice] = []

        if shutil.which("hcitool"):
            # Start LE scan in background
            proc = subprocess.Popen(
                ["hcitool", "-i", self.interface, "lescan", "--duplicates"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                out, _ = proc.communicate(timeout=duration)
            except subprocess.TimeoutExpired:
                proc.terminate()
                out, _ = proc.communicate()

            seen = set()
            for line in (out or "").splitlines():
                m = re.match(r"([0-9A-Fa-f:]{17})\s*(.*)", line)
                if m and m.group(1) not in seen:
                    addr = m.group(1)
                    seen.add(addr)
                    name = m.group(2).strip() or "Unknown"
                    dev = BluetoothDevice(
                        address=addr,
                        name=name,
                        device_type="BLE",
                        manufacturer=lookup_manufacturer(addr),
                        discovered_at=datetime.now(timezone.utc).isoformat(),
                    )
                    devices.append(dev)

        return devices

    def get_device_info(self, address: str) -> Optional[BluetoothDevice]:
        """Get detailed info for a specific device."""
        if shutil.which("bluetoothctl"):
            out, _, rc = self._run(["bluetoothctl", "info", address])
            if rc == 0 and "Device" in out:
                return self._parse_bluetoothctl_info(address, out)
        return None

    def _parse_bluetoothctl_info(self, address: str, output: str) -> BluetoothDevice:
        dev = BluetoothDevice(
            address=address,
            discovered_at=datetime.now(timezone.utc).isoformat(),
            manufacturer=lookup_manufacturer(address),
        )
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("Name:"):
                dev.name = line.split(":", 1)[1].strip()
            elif line.startswith("Alias:") and dev.name == "Unknown":
                dev.name = line.split(":", 1)[1].strip()
            elif line.startswith("AddressType:"):
                dev.address_type = line.split(":", 1)[1].strip().lower()
            elif line.startswith("UUID:"):
                uuid_match = re.search(r"\(([0-9a-fA-F-]+)\)", line)
                if uuid_match:
                    dev.uuids.append(uuid_match.group(1))
            elif "RSSI:" in line:
                rssi_match = re.search(r"(-?\d+)", line.split("RSSI:")[1])
                if rssi_match:
                    dev.rssi = int(rssi_match.group(1))
            elif "ManufacturerData Key:" in line:
                mid_match = re.search(r"0x([0-9a-fA-F]+)", line)
                if mid_match:
                    dev.manufacturer_id = int(mid_match.group(1), 16)

        # Determine device type from UUIDs
        has_bredr = any("1101" in u or "1105" in u or "110a" in u for u in dev.uuids)
        has_ble = any("1800" in u or "1801" in u or "180a" in u for u in dev.uuids)
        if has_bredr and has_ble:
            dev.device_type = "Dual"
        elif has_ble:
            dev.device_type = "BLE"
        elif has_bredr:
            dev.device_type = "BR/EDR"

        return dev


# ---------------------------------------------------------------------------
# Async BLE scanner using bleak (optional dependency)
# ---------------------------------------------------------------------------

class BleakScanner:
    """BLE scanner using the bleak library (cross-platform)."""

    def __init__(self, interface: str | None = None):
        self.interface = interface
        self._bleak_available = False
        try:
            import bleak  # noqa: F401
            self._bleak_available = True
        except ImportError:
            log.info("bleak not installed — BLE scanning via bleak unavailable")

    @property
    def available(self) -> bool:
        return self._bleak_available

    async def scan(self, duration: float = 10.0) -> list[BluetoothDevice]:
        if not self._bleak_available:
            return []

        from bleak import BleakScanner as _BS

        scanner_kwargs = {}
        if self.interface:
            scanner_kwargs["adapter"] = self.interface

        # bleak >=0.21 split BLEDevice (identity) from AdvertisementData (the
        # per-scan RSSI/service-UUID/manufacturer-data payload); BLEDevice no
        # longer carries .rssi or .metadata. return_adv=True gets both, as
        # {address: (BLEDevice, AdvertisementData)}.
        discovered = await _BS.discover(timeout=duration, return_adv=True, **scanner_kwargs)
        devices: list[BluetoothDevice] = []
        for address, (d, adv) in discovered.items():
            dev = BluetoothDevice(
                address=address,
                name=d.name or "Unknown",
                address_type="public" if ":" in address else "random",
                device_type="BLE",
                rssi=adv.rssi,
                manufacturer=lookup_manufacturer(address),
                discovered_at=datetime.now(timezone.utc).isoformat(),
            )
            if adv.service_uuids:
                dev.uuids = list(adv.service_uuids)
            if adv.manufacturer_data:
                dev.manufacturer_id = next(iter(adv.manufacturer_data))
            devices.append(dev)
        return devices


# ---------------------------------------------------------------------------
# Unified scanner interface
# ---------------------------------------------------------------------------

class BluetoothScanner:
    """Unified scanner that picks the best available method."""

    def __init__(self, interface: str = "hci0"):
        self.interface = interface
        self.cli = CLIScanner(interface)
        self.bleak = BleakScanner(interface)

    def discover_all(self, duration: int = 10) -> list[BluetoothDevice]:
        """Discover both BR/EDR and BLE devices."""
        devices: list[BluetoothDevice] = []

        log.info("Starting BR/EDR scan on %s (%ds)...", self.interface, duration)
        devices.extend(self.cli.scan_bredr(duration))

        log.info("Starting BLE scan on %s (%ds)...", self.interface, duration)
        if self.bleak.available:
            ble_devs = asyncio.run(self.bleak.scan(float(duration)))
            devices.extend(ble_devs)
        else:
            devices.extend(self.cli.scan_ble(duration))

        # Deduplicate by MAC
        seen: dict[str, BluetoothDevice] = {}
        for d in devices:
            key = d.address.upper()
            if key in seen:
                # Merge: prefer the entry with more info
                existing = seen[key]
                if d.name != "Unknown" and existing.name == "Unknown":
                    existing.name = d.name
                if d.rssi is not None and existing.rssi is None:
                    existing.rssi = d.rssi
                existing.uuids = list(set(existing.uuids + d.uuids))
                if existing.device_type != d.device_type:
                    existing.device_type = "Dual"
            else:
                seen[key] = d

        return list(seen.values())

    def scan(
        self, target_mac: str | None = None, timeout: int = 10,
    ) -> list[dict]:
        """Discover devices and return them as dictionaries.

        When ``target_mac`` is given, only the matching device is returned.
        """
        devices = self.discover_all(duration=timeout)
        if target_mac:
            target = target_mac.upper()
            devices = [d for d in devices if d.address.upper() == target]
        return [d.to_dict() for d in devices]

    def get_device_details(self, address: str) -> Optional[BluetoothDevice]:
        """Get detailed info for a single device."""
        return self.cli.get_device_info(address)
