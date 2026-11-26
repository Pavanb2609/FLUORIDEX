"""Byte-level tests for fluoridex.exploitation.packet_builder.

Pure functions, no hardware needed. The expected hex strings here were
cross-checked by hand against the Bluetooth Core Spec frame layouts before
being pinned as regression values.
"""
import pytest

from fluoridex.exploitation import packet_builder as pb


def test_exchange_mtu_request_bytes():
    assert pb.build_exchange_mtu_request(55).hex() == "023700"


def test_exchange_mtu_request_bounds():
    with pytest.raises(ValueError):
        pb.build_exchange_mtu_request(22)
    with pytest.raises(ValueError):
        pb.build_exchange_mtu_request(0x10000)


def test_read_multiple_variable_request_bytes():
    req = pb.build_read_multiple_variable_request([3, 5, 7, 9])
    assert req.hex() == "20" + "0300" + "0500" + "0700" + "0900"


def test_read_multiple_variable_request_rejects_bad_handles():
    with pytest.raises(ValueError):
        pb.build_read_multiple_variable_request([])
    with pytest.raises(ValueError):
        pb.build_read_multiple_variable_request([0])  # handle 0 is reserved
    with pytest.raises(ValueError):
        pb.build_read_multiple_variable_request([0x10000])


def test_credit_based_connection_request_bytes():
    req = pb.build_credit_based_connection_request(
        psm=0x0027, mtu=0xFFEB, mps=64, initial_credits=10, scids=[0x0040], ident=1,
    )
    # code(0x17) + ident(1) + len(0x000A) + psm + mtu + mps + credits + scid
    assert req.hex() == "17" + "01" + "0a00" + "2700" + "ebff" + "4000" + "0a00" + "4000"


def test_credit_based_connection_request_multi_cid():
    req = pb.build_credit_based_connection_request(
        psm=0x0027, mtu=517, mps=64, initial_credits=1, scids=[0x40, 0x41, 0x42],
    )
    assert len(req) == 4 + 8 + 3 * 2  # signaling header + fixed fields + 3 cids
    assert req[2:4].hex() == "0e00"  # length field = 14 (8 fixed + 3*2 cids)


def test_credit_based_connection_request_rejects_too_many_cids():
    with pytest.raises(ValueError):
        pb.build_credit_based_connection_request(
            psm=0x27, mtu=517, mps=64, initial_credits=1, scids=[1, 2, 3, 4, 5, 6],
        )


def test_l2cap_frame_bytes():
    frame = pb.build_l2cap_frame(0x0004, b"\x02\x37\x00")
    assert frame.hex() == "0300" + "0400" + "023700"


def test_hci_acl_data_packet_bytes():
    pkt = pb.build_hci_acl_data_packet(0x002A, b"\x03\x00\x04\x00\x02\x37\x00")
    # 0x02 (ACL indicator) + handle_flags(u16 LE) + len(u16 LE) + l2cap frame
    # handle=0x02A, pb_flag=0 (Host->Controller "first packet") ->
    # handle_flags = 0x0 << 12 | 0x02A = 0x002A
    assert pkt[:1].hex() == "02"
    assert pkt[1:3].hex() == "2a00"
    assert pkt[3:5].hex() == "0700"
    assert pkt[5:] == b"\x03\x00\x04\x00\x02\x37\x00"


def test_hci_acl_data_packet_pb_flag_2_or_3_is_rejected():
    # Those values only describe Controller->Host flush behaviour; the Host
    # sending them is a real bug (see build_hci_acl_data_packet's docstring)
    # that we don't want silently reintroduced.
    with pytest.raises(ValueError):
        pb.build_hci_acl_data_packet(0x0005, b"\x00", pb_flag=2)
    with pytest.raises(ValueError):
        pb.build_hci_acl_data_packet(0x0005, b"\x00", pb_flag=3)


def test_hci_acl_data_packet_rejects_oversized_handle():
    with pytest.raises(ValueError):
        pb.build_hci_acl_data_packet(0x1000, b"\x00")


def test_full_40129_frame_matches_manual_trace():
    # Matches the hand-verified trace from the CLI dry run.
    mtu_req = pb.build_l2cap_frame(pb.L2CAP_CID_ATT, pb.build_exchange_mtu_request(55))
    assert mtu_req.hex() == "03000400023700"

    read_req = pb.build_l2cap_frame(
        pb.L2CAP_CID_ATT, pb.build_read_multiple_variable_request([3, 5, 7, 9])
    )
    assert read_req.hex() == "09000400200300050007000900"


def test_full_35673_frame_matches_manual_trace():
    conn_req = pb.build_l2cap_frame(
        pb.L2CAP_CID_LE_SIGNALING,
        pb.build_credit_based_connection_request(
            psm=pb.EATT_PSM, mtu=0xFFEB, mps=64, initial_credits=10, scids=[0x0040],
        ),
    )
    assert conn_req.hex() == "0e00050017010a002700ebff40000a004000"


def test_read_request_bytes():
    assert pb.build_read_request(0x0003).hex() == "0a0300"


def test_read_request_rejects_bad_handle():
    with pytest.raises(ValueError):
        pb.build_read_request(0)


def test_parse_error_response():
    # opcode(0x01) + request_opcode(0x0A) + handle(0x0005) + error(0x0A Attribute Not Found)
    pdu = bytes.fromhex("010a" + "0500" + "0a")
    r = pb.parse_att_response(pdu)
    assert r["kind"] == "error"
    assert r["handle"] == 0x0005
    assert r["error_name"] == "Attribute Not Found"


def test_parse_mtu_response():
    pdu = bytes.fromhex("03") + (217).to_bytes(2, "little")
    r = pb.parse_att_response(pdu)
    assert r == {"opcode": 0x03, "kind": "mtu_rsp", "server_mtu": 217}


def test_parse_read_response():
    pdu = b"\x0b" + b"hello"
    r = pb.parse_att_response(pdu)
    assert r["kind"] == "read_rsp" and r["value"] == b"hello"


def test_parse_empty_pdu():
    assert pb.parse_att_response(b"")["kind"] == "empty"
