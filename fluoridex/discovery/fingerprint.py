"""Android device fingerprinting over Bluetooth and ADB.

Collects Android version, security patch level, build information,
and Bluetooth stack details to determine CVE applicability.
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger(__name__)


@dataclass
class AndroidFingerprint:
    android_version: str = ""
    api_level: int | None = None
    security_patch_level: str = ""  # YYYY-MM-DD
    build_id: str = ""
    build_fingerprint: str = ""
    device_model: str = ""
    device_brand: str = ""
    bluetooth_module_version: str = ""
    kernel_version: str = ""
    is_rooted: bool | None = None
    source: str = ""  # "adb", "ble_dis", "manual"
    software_revision_raw: str = ""  # DIS 0x2A28, free-form, rarely the OS version
    supports_eatt: bool | None = None  # from Server Supported Features (0x2B3A), if read

    def to_dict(self) -> dict:
        return {
            "android_version": self.android_version,
            "api_level": self.api_level,
            "security_patch_level": self.security_patch_level,
            "build_id": self.build_id,
            "build_fingerprint": self.build_fingerprint,
            "device_model": self.device_model,
            "device_brand": self.device_brand,
            "bluetooth_module_version": self.bluetooth_module_version,
            "kernel_version": self.kernel_version,
            "is_rooted": self.is_rooted,
            "source": self.source,
            "software_revision_raw": self.software_revision_raw,
            "supports_eatt": self.supports_eatt,
        }


class ADBFingerprinter:
    """Collect device information via Android Debug Bridge."""

    def __init__(self, serial: str | None = None):
        self.serial = serial
        self._adb = shutil.which("adb")

    @property
    def available(self) -> bool:
        return self._adb is not None

    def _run_adb(self, *args: str, timeout: int = 10) -> Optional[str]:
        if not self._adb:
            return None
        cmd = [self._adb]
        if self.serial:
            cmd.extend(["-s", self.serial])
        cmd.extend(args)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout.strip() if r.returncode == 0 else None
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return None

    def _getprop(self, prop: str) -> str:
        result = self._run_adb("shell", "getprop", prop)
        return result.strip() if result else ""

    def is_device_connected(self) -> bool:
        """Check if an ADB device is connected."""
        result = self._run_adb("devices")
        if not result:
            return False
        lines = result.strip().splitlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                if self.serial is None or parts[0] == self.serial:
                    return True
        return False

    def fingerprint(self) -> Optional[AndroidFingerprint]:
        """Collect full device fingerprint via ADB."""
        if not self.is_device_connected():
            log.warning("No ADB device connected")
            return None

        fp = AndroidFingerprint(source="adb")

        fp.android_version = self._getprop("ro.build.version.release")
        api_str = self._getprop("ro.build.version.sdk")
        if api_str.isdigit():
            fp.api_level = int(api_str)
        fp.security_patch_level = self._getprop("ro.build.version.security_patch")
        fp.build_id = self._getprop("ro.build.display.id")
        fp.build_fingerprint = self._getprop("ro.build.fingerprint")
        fp.device_model = self._getprop("ro.product.model")
        fp.device_brand = self._getprop("ro.product.brand")
        fp.kernel_version = self._run_adb("shell", "uname", "-r") or ""

        # Bluetooth module version
        bt_apex = self._getprop("ro.apex.updatable")
        bt_module = self._run_adb(
            "shell", "pm", "list", "packages", "--show-versioncode",
            "com.android.btservices"
        )
        if bt_module:
            fp.bluetooth_module_version = bt_module

        # Root check
        su_check = self._run_adb("shell", "which", "su")
        fp.is_rooted = bool(su_check and "su" in su_check)

        return fp


class BLEFingerprinter:
    """Collect device information from BLE Device Information Service (DIS).

    The DIS (UUID 0x180A) exposes manufacturer name, model number,
    firmware revision, and software revision as GATT characteristics.
    """

    # DIS characteristic UUIDs
    DIS_UUID = "0000180a-0000-1000-8000-00805f9b34fb"
    CHAR_MANUFACTURER = "00002a29-0000-1000-8000-00805f9b34fb"
    CHAR_MODEL = "00002a24-0000-1000-8000-00805f9b34fb"
    CHAR_FIRMWARE_REV = "00002a26-0000-1000-8000-00805f9b34fb"
    CHAR_SOFTWARE_REV = "00002a28-0000-1000-8000-00805f9b34fb"
    CHAR_SYSTEM_ID = "00002a23-0000-1000-8000-00805f9b34fb"

    def __init__(self):
        self._bleak_available = False
        try:
            import bleak  # noqa: F401
            self._bleak_available = True
        except ImportError:
            pass

    async def read_dis(self, address: str) -> AndroidFingerprint:
        """Read Device Information Service characteristics via BLE."""
        fp = AndroidFingerprint(source="ble_dis")

        if not self._bleak_available:
            log.warning("bleak not installed — cannot read DIS")
            return fp

        from bleak import BleakClient

        from .gatt_enum import parse_server_features_eatt

        try:
            async with BleakClient(address, timeout=15.0) as client:
                for svc in client.services:
                    for char in svc.characteristics:
                        uuid_lower = char.uuid.lower()
                        # Server Supported Features (0x2B3A): bit 0 = EATT.
                        # This is a real capability signal, unlike the DIS
                        # guesses below — a server that doesn't support EATT
                        # can't be hit by CVE-2023-35673's trigger path.
                        if uuid_lower[4:8] == "2b3a":
                            try:
                                raw = await client.read_gatt_char(char.uuid)
                                fp.supports_eatt = parse_server_features_eatt(bytes(raw))
                            except Exception as e:
                                log.debug("Cannot read server features: %s", e)
                    if "180a" not in svc.uuid.lower():
                        continue
                    for char in svc.characteristics:
                        try:
                            val = await client.read_gatt_char(char.uuid)
                            text = val.decode("utf-8", errors="replace").strip()
                            uuid_lower = char.uuid.lower()
                            if "2a29" in uuid_lower:
                                fp.device_brand = text
                            elif "2a24" in uuid_lower:
                                fp.device_model = text
                            elif "2a26" in uuid_lower:
                                fp.bluetooth_module_version = text
                            elif "2a28" in uuid_lower:
                                # Software Revision is free-form and set by
                                # whatever wrote the GATT server. On a stock
                                # Android phone this is virtually never the
                                # Android OS version — don't guess into
                                # android_version, which feeds the CVE
                                # checker and would silently produce a wrong
                                # verdict. Surface it separately instead.
                                fp.software_revision_raw = text
                        except Exception:
                            continue
        except Exception as e:
            log.warning("BLE DIS read failed for %s: %s", address, e)

        return fp


class DeviceFingerprinter:
    """Unified fingerprinting using all available methods."""

    def __init__(self, adb_serial: str | None = None):
        self.adb = ADBFingerprinter(adb_serial)

    def fingerprint(
        self, target_mac: str | None = None, use_adb: bool = True
    ) -> AndroidFingerprint:
        """Collect the best available fingerprint.

        ADB (when connected) is the only source for the two fields the CVE
        checker actually needs — Android version and security patch level —
        because neither is reliably exposed over BLE by a stock phone. Not
        every phone will have adb reachable (no USB debugging, no cable, a
        locked bootloader refusing it), so this also runs the BLE-only path
        and merges in whatever it can get passively: model/brand from Device
        Information Service if present, and EATT support from Server
        Supported Features — real capability evidence, gathered without
        sending anything malformed.
        """
        fp = AndroidFingerprint(source="none")

        if use_adb and self.adb.available:
            adb_fp = self.adb.fingerprint()
            if adb_fp:
                fp = adb_fp
                log.info(
                    "ADB fingerprint: Android %s, SPL %s, model %s",
                    fp.android_version, fp.security_patch_level, fp.device_model,
                )

        if target_mac:
            import asyncio

            ble_fp = BLEFingerprinter()
            if ble_fp._bleak_available:
                try:
                    ble = asyncio.run(ble_fp.read_dis(target_mac))
                except Exception as e:
                    log.warning("BLE probe failed for %s: %s", target_mac, e)
                    ble = None
                if ble:
                    # Merge: keep whatever adb already gave us (it's exact),
                    # fill in only what adb didn't provide.
                    fp.device_model = fp.device_model or ble.device_model
                    fp.device_brand = fp.device_brand or ble.device_brand
                    fp.bluetooth_module_version = (
                        fp.bluetooth_module_version or ble.bluetooth_module_version
                    )
                    fp.software_revision_raw = ble.software_revision_raw
                    fp.supports_eatt = ble.supports_eatt
                    if fp.source == "none":
                        fp.source = "ble_dis"
                    elif fp.source == "adb":
                        fp.source = "adb+ble"
            else:
                log.info("bleak not installed — skipping passive BLE probe")

        if not fp.android_version or not fp.security_patch_level:
            log.warning(
                "Could not determine Android version/SPL automatically "
                "(need adb, or read them from Settings → About phone)"
            )

        return fp

    @staticmethod
    def from_manual_input(
        android_version: str = "",
        security_patch_level: str = "",
        device_model: str = "",
    ) -> AndroidFingerprint:
        """Create a fingerprint from manually provided information."""
        return AndroidFingerprint(
            android_version=android_version,
            security_patch_level=security_patch_level,
            device_model=device_model,
            source="manual",
        )
