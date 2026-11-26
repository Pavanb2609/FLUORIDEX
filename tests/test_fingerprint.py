from fluoridex.discovery.fingerprint import (
    AndroidFingerprint,
    BLEFingerprinter,
    DeviceFingerprinter,
)


def test_no_adb_no_target_returns_empty_fingerprint():
    fp = DeviceFingerprinter().fingerprint(use_adb=False)
    assert fp.source == "none"
    assert not fp.android_version and not fp.security_patch_level


def test_ble_dis_software_revision_is_not_assumed_to_be_android_version():
    # Regression: an earlier version of this code wrote DIS 0x2A28
    # (Software Revision String) straight into android_version. That field
    # is free-form and set by whoever wrote the GATT server -- on a stock
    # phone it is essentially never the OS version, and feeding it into the
    # CVE checker as android_version would produce a confidently wrong
    # verdict. It must land in software_revision_raw instead.
    fp = AndroidFingerprint(source="ble_dis")
    fp.software_revision_raw = "FW-1.2.3-NOT-ANDROID"
    assert fp.android_version == ""
    assert fp.software_revision_raw == "FW-1.2.3-NOT-ANDROID"


def test_adb_result_is_not_overwritten_by_weaker_ble_data(monkeypatch):
    from fluoridex.discovery import fingerprint as mod

    adb_fp = AndroidFingerprint(
        source="adb", android_version="13", security_patch_level="2023-11-01",
        device_model="Pixel 7",
    )
    monkeypatch.setattr(mod.ADBFingerprinter, "available", property(lambda self: True))
    monkeypatch.setattr(mod.ADBFingerprinter, "fingerprint", lambda self: adb_fp)

    ble_fp = AndroidFingerprint(source="ble_dis", device_model="should-not-override", supports_eatt=True)

    class _FakeBLE:
        _bleak_available = True

        async def read_dis(self, address):
            return ble_fp

    monkeypatch.setattr(mod, "BLEFingerprinter", _FakeBLE)

    result = DeviceFingerprinter().fingerprint(target_mac="AA:BB:CC:DD:EE:FF")
    assert result.android_version == "13"  # from adb, kept
    assert result.device_model == "Pixel 7"  # adb's value wins, not BLE's
    assert result.supports_eatt is True  # only BLE could provide this -- merged in
    assert result.source == "adb+ble"


def test_ble_only_path_when_adb_unavailable(monkeypatch):
    from fluoridex.discovery import fingerprint as mod

    monkeypatch.setattr(mod.ADBFingerprinter, "available", property(lambda self: False))

    ble_fp = AndroidFingerprint(source="ble_dis", device_model="Galaxy S10", supports_eatt=False)

    class _FakeBLE:
        _bleak_available = True

        async def read_dis(self, address):
            return ble_fp

    monkeypatch.setattr(mod, "BLEFingerprinter", _FakeBLE)

    result = DeviceFingerprinter().fingerprint(target_mac="F4:7D:EF:14:85:5F")
    assert result.device_model == "Galaxy S10"
    assert result.supports_eatt is False
    assert result.source == "ble_dis"
    assert not result.android_version  # BLE DIS legitimately can't give this


def test_ble_probe_failure_does_not_crash_fingerprint(monkeypatch):
    from fluoridex.discovery import fingerprint as mod

    monkeypatch.setattr(mod.ADBFingerprinter, "available", property(lambda self: False))

    class _FakeBLE:
        _bleak_available = True

        async def read_dis(self, address):
            raise RuntimeError("device unreachable")

    monkeypatch.setattr(mod, "BLEFingerprinter", _FakeBLE)

    result = DeviceFingerprinter().fingerprint(target_mac="AA:BB:CC:DD:EE:FF")
    assert result.source == "none"


def test_bleak_not_installed_returns_empty_fingerprint_not_an_exception():
    bf = BLEFingerprinter()
    bf._bleak_available = False
    import asyncio

    fp = asyncio.run(bf.read_dis("AA:BB:CC:DD:EE:FF"))
    assert fp.device_model == "" and fp.android_version == ""
