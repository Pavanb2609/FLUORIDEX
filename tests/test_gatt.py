from fluoridex.discovery.gatt_enum import GATTProfile, parse_server_features_eatt


def test_eatt_bit():
    assert parse_server_features_eatt(b"\x01") is True
    assert parse_server_features_eatt(b"\x02") is False
    assert parse_server_features_eatt(b"") is None


def test_capabilities_default_to_unknown():
    p = GATTProfile(address="AA:BB:CC:DD:EE:FF")
    assert p.supports_eatt is None and p.supports_read_multiple is None
