import os
import struct

import pytest

from fluoridex.protocol.pcap_analyzer import PCAPAnalyzer


@pytest.fixture
def analyzer():
    a = PCAPAnalyzer()
    a._has_tshark = False  # exercise the native parser deterministically
    return a


def test_benign_traffic_has_no_indicators(analyzer, btsnoop, credit_conn_req, tmp_path):
    f = btsnoop(tmp_path / "ok.log", [
        btsnoop.att(struct.pack("<BH", 0x02, 247)),
        btsnoop.att(struct.pack("<BH", 0x03, 185)),
        btsnoop.att(struct.pack("<B3H", 0x0E, 3, 5, 7)),  # normal Read Multiple
        btsnoop.signaling(credit_conn_req(mtu=517)),
    ])
    r = analyzer.analyze(str(f))
    assert r.negotiated_mtu == 185
    assert len(r.read_multi_requests) == 1
    assert r.max_eatt_mtu == 517
    assert not r.cve_40129_indicators and not r.cve_35673_indicators


def test_trigger_traffic_is_flagged(analyzer, btsnoop, credit_conn_req, tmp_path):
    f = btsnoop(tmp_path / "bad.log", [
        btsnoop.signaling(credit_conn_req(mtu=0xFFEB)),
        btsnoop.att(struct.pack("<B3H", 0x20, 3, 5, 7)),
    ])
    r = analyzer.analyze(str(f))
    assert r.max_eatt_mtu == 0xFFEB
    assert len(r.cve_35673_indicators) == 1
    assert len(r.cve_40129_indicators) == 1
    assert r.read_multi_requests[0].handles == [3, 5, 7]


def test_eatt_channel_traffic_is_tracked(analyzer, btsnoop, credit_conn_req, tmp_path):
    from tests.conftest import _acl  # noqa
    f = btsnoop(tmp_path / "eatt.log", [
        btsnoop.signaling(credit_conn_req(mtu=300, scids=(0x0041,))),
        _acl(0x0041, struct.pack("<B3H", 0x20, 1, 2, 3)),
    ])
    r = analyzer.analyze(str(f))
    assert r.read_multi_requests and r.read_multi_requests[0].is_eatt


def test_random_bytes_produce_no_findings(analyzer, tmp_path):
    f = tmp_path / "random.bin"
    f.write_bytes(os.urandom(50_000))
    r = analyzer.analyze(str(f))
    assert r.packet_count == 0 and not r.att_packets
    assert not r.cve_40129_indicators and not r.cve_35673_indicators
    assert r.errors  # says it could not parse, rather than guessing


def test_missing_file(analyzer, tmp_path):
    assert analyzer.analyze(str(tmp_path / "nope")).errors


def test_truncated_btsnoop_does_not_crash(analyzer, btsnoop, tmp_path):
    f = btsnoop(tmp_path / "t.log", [btsnoop.att(b"\x02\x00\x01")])
    f.write_bytes(f.read_bytes()[:-3])
    assert analyzer.analyze(str(f)).errors


@pytest.mark.skipif(not __import__("shutil").which("tshark"), reason="tshark not installed")
def test_tshark_path_matches_native_parser(tmp_path, credit_conn_req):
    from tests.conftest import _acl

    packets = [
        _acl(5, credit_conn_req(mtu=0xFFEB)),
        _acl(4, struct.pack("<B3H", 0x20, 3, 5, 7)),
    ]
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 201)  # DLT 201: H4 + phdr
    for i, p in enumerate(packets):
        d = struct.pack(">I", 0) + p
        out += struct.pack("<IIII", 1700000000 + i, 0, len(d), len(d)) + d
    f = tmp_path / "t.pcap"
    f.write_bytes(out)

    r = PCAPAnalyzer().analyze(str(f))
    assert r.max_eatt_mtu == 0xFFEB
    assert len(r.cve_35673_indicators) == 1
    assert len(r.cve_40129_indicators) == 1
