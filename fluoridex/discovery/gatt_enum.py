"""GATT service and characteristic enumeration.

Enumerates GATT services, characteristics, and descriptors on a target
device to identify exposed attack surface relevant to CVE-2023-40129
and CVE-2023-35673 (Read Multiple support).
"""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger(__name__)


# Well-known GATT service UUIDs
KNOWN_SERVICES = {
    "1800": "Generic Access",
    "1801": "Generic Attribute",
    "180a": "Device Information",
    "180f": "Battery Service",
    "1810": "Blood Pressure",
    "1811": "Alert Notification",
    "1812": "Human Interface Device",
    "1813": "Scan Parameters",
    "1814": "Running Speed and Cadence",
    "1816": "Cycling Speed and Cadence",
    "181c": "User Data",
    "fef3": "Google Fast Pair",
}


SERVER_FEATURES_UUID = "2b3a"


def parse_server_features_eatt(value: bytes) -> bool | None:
    """Return whether the Server Supported Features value advertises EATT."""
    if not value:
        return None
    return bool(value[0] & 0x01)


@dataclass
class GATTCharacteristic:
    uuid: str
    handle: int | None = None
    properties: list[str] = field(default_factory=list)
    value: bytes | None = None
    name: str = ""


@dataclass
class GATTService:
    uuid: str
    name: str = ""
    start_handle: int | None = None
    end_handle: int | None = None
    characteristics: list[GATTCharacteristic] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "uuid": self.uuid,
            "name": self.name,
            "start_handle": self.start_handle,
            "end_handle": self.end_handle,
            "characteristics": [
                {
                    "uuid": c.uuid,
                    "handle": c.handle,
                    "properties": c.properties,
                    "name": c.name,
                }
                for c in self.characteristics
            ],
        }


@dataclass
class GATTProfile:
    address: str
    services: list[GATTService] = field(default_factory=list)
    # None = could not be determined. Read Multiple Variable Length is an ATT
    # opcode with no advertised capability bit, so it is never inferred.
    supports_read_multiple: bool | None = None
    supports_eatt: bool | None = None
    mtu: int | None = None
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "service_count": len(self.services),
            "services": [s.to_dict() for s in self.services],
            "supports_read_multiple": self.supports_read_multiple,
            "supports_eatt": self.supports_eatt,
            "mtu": self.mtu,
            "error": self.error,
        }


class GATTEnumerator:
    """Enumerate GATT services and characteristics."""

    def __init__(self, interface: str = "hci0"):
        self.interface = interface

    async def enumerate_bleak(self, address: str) -> GATTProfile:
        """Enumerate GATT using bleak (preferred method)."""
        profile = GATTProfile(address=address)

        try:
            from bleak import BleakClient
        except ImportError:
            profile.error = "bleak not installed"
            return profile

        try:
            async with BleakClient(address, timeout=15.0) as client:
                profile.mtu = client.mtu_size

                for svc in client.services:
                    short_uuid = svc.uuid[4:8].lower()
                    service = GATTService(
                        uuid=svc.uuid,
                        name=KNOWN_SERVICES.get(short_uuid, ""),
                        start_handle=svc.handle,
                    )

                    for char in svc.characteristics:
                        props = []
                        for p in char.properties:
                            props.append(p)

                        gatt_char = GATTCharacteristic(
                            uuid=char.uuid,
                            handle=char.handle,
                            properties=props,
                            name=char.description or "",
                        )
                        service.characteristics.append(gatt_char)

                    profile.services.append(service)

                # Server Supported Features (0x2B3A): bit 0 = EATT supported.
                # (Client Supported Features 0x2B29 is written by clients, so
                # its presence says nothing about the server.)
                for svc in profile.services:
                    for char in svc.characteristics:
                        if char.uuid[4:8].lower() == SERVER_FEATURES_UUID:
                            try:
                                raw = await client.read_gatt_char(char.handle)
                            except Exception as e:  # unreadable / needs pairing
                                log.debug("Cannot read server features: %s", e)
                                continue
                            char.value = bytes(raw)
                            profile.supports_eatt = parse_server_features_eatt(char.value)

        except Exception as e:
            profile.error = str(e)
            log.warning("GATT enumeration failed for %s: %s", address, e)

        return profile

    def enumerate_gatttool(self, address: str) -> GATTProfile:
        """Enumerate GATT using gatttool (fallback)."""
        profile = GATTProfile(address=address)

        if not shutil.which("gatttool"):
            profile.error = "gatttool not found"
            return profile

        try:
            # Discover primary services
            result = subprocess.run(
                ["gatttool", "-i", self.interface, "-b", address,
                 "--primary"],
                capture_output=True, text=True, timeout=15,
            )
            if result.returncode != 0:
                profile.error = f"gatttool failed: {result.stderr.strip()}"
                return profile

            for line in result.stdout.splitlines():
                # Format: attr handle = 0x0001, end grp handle = 0x0005 uuid: 00001801-...
                m = re.match(
                    r"attr handle = (0x[0-9a-fA-F]+), "
                    r"end grp handle = (0x[0-9a-fA-F]+) "
                    r"uuid: ([0-9a-fA-F-]+)",
                    line.strip(),
                )
                if m:
                    start_h = int(m.group(1), 16)
                    end_h = int(m.group(2), 16)
                    uuid = m.group(3)
                    short = uuid[4:8].lower() if len(uuid) >= 8 else uuid.lower()
                    svc = GATTService(
                        uuid=uuid,
                        name=KNOWN_SERVICES.get(short, ""),
                        start_handle=start_h,
                        end_handle=end_h,
                    )
                    profile.services.append(svc)

            # Discover characteristics for each service
            result2 = subprocess.run(
                ["gatttool", "-i", self.interface, "-b", address,
                 "--characteristics"],
                capture_output=True, text=True, timeout=15,
            )
            for line in result2.stdout.splitlines():
                m = re.match(
                    r"handle = (0x[0-9a-fA-F]+), "
                    r"char properties = (0x[0-9a-fA-F]+), "
                    r"char value handle = (0x[0-9a-fA-F]+), "
                    r"uuid = ([0-9a-fA-F-]+)",
                    line.strip(),
                )
                if m:
                    handle = int(m.group(1), 16)
                    props_byte = int(m.group(2), 16)
                    uuid = m.group(4)

                    props = []
                    if props_byte & 0x02:
                        props.append("read")
                    if props_byte & 0x08:
                        props.append("write")
                    if props_byte & 0x10:
                        props.append("notify")
                    if props_byte & 0x20:
                        props.append("indicate")

                    char = GATTCharacteristic(
                        uuid=uuid, handle=handle, properties=props,
                    )

                    # Assign to the right service
                    for svc in profile.services:
                        if (svc.start_handle and svc.end_handle
                                and svc.start_handle <= handle <= svc.end_handle):
                            svc.characteristics.append(char)
                            break

        except subprocess.TimeoutExpired:
            profile.error = "gatttool timed out"
        except FileNotFoundError:
            profile.error = "gatttool not found"

        return profile

    def enumerate(self, address: str) -> GATTProfile:
        """Enumerate using the best available method."""
        try:
            import bleak  # noqa: F401
            return asyncio.run(self.enumerate_bleak(address))
        except ImportError:
            return self.enumerate_gatttool(address)
