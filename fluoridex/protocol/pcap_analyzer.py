"""PCAP/BTSnoop analysis for Bluetooth HCI traffic.

Parses packet captures to identify GATT Read Multiple Variable Length
requests/responses and EATT connection setup relevant to the target CVEs.
"""

from __future__ import annotations

import logging
import os
import struct
import subprocess
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

# ATT opcodes relevant to CVE analysis
ATT_READ_MULTIPLE_REQ = 0x0E
ATT_READ_MULTIPLE_RSP = 0x0F
ATT_READ_MULTIPLE_VARIABLE_REQ = 0x20  # Read Multiple Variable Length
ATT_READ_MULTIPLE_VARIABLE_RSP = 0x21
ATT_ERROR_RSP = 0x01
ATT_MTU_REQ = 0x02
ATT_MTU_RSP = 0x03

# L2CAP channel IDs
L2CAP_ATT_CID = 0x0004
L2CAP_SIGNALING_CID = 0x0001
L2CAP_LE_SIGNALING_CID = 0x0005

# L2CAP signaling commands
L2CAP_CREDIT_BASED_CONN_REQ = 0x17
L2CAP_CREDIT_BASED_CONN_RSP = 0x18

EATT_SPEC_MAX_MTU = 517
BTSNOOP_MAGIC = b"btsnoop\x00"
BTSNOOP_DATALINK_H4 = 1002
# BTSnoop timestamps are microseconds since 0000-01-01; this is the delta to the Unix epoch
BTSNOOP_EPOCH_DELTA_US = 0x00E03AB44A676000

ATT_OPCODE_NAMES = {
    ATT_READ_MULTIPLE_REQ: "ATT_READ_MULTIPLE_REQ",
    ATT_READ_MULTIPLE_RSP: "ATT_READ_MULTIPLE_RSP",
    ATT_READ_MULTIPLE_VARIABLE_REQ: "ATT_READ_MULTIPLE_VARIABLE_REQ",
    ATT_READ_MULTIPLE_VARIABLE_RSP: "ATT_READ_MULTIPLE_VARIABLE_RSP",
    ATT_ERROR_RSP: "ATT_ERROR_RSP",
    ATT_MTU_REQ: "ATT_EXCHANGE_MTU_REQ",
    ATT_MTU_RSP: "ATT_EXCHANGE_MTU_RSP",
}


@dataclass
class PacketInfo:
    """Single parsed BT packet."""
    timestamp: float = 0.0
    direction: str = ""  # "TX" or "RX"
    l2cap_cid: int = 0
    att_opcode: int = 0
    att_opcode_name: str = ""
    raw_length: int = 0
    handles: list[int] = field(default_factory=list)
    mtu: int = 0
    eatt_mtu: int = 0
    is_eatt: bool = False
    raw_hex: str = ""

    def to_dict(self) -> dict:
        d = {
            "timestamp": self.timestamp,
            "direction": self.direction,
            "opcode": self.att_opcode_name or f"0x{self.att_opcode:02X}",
            "length": self.raw_length,
        }
        if self.handles:
            d["handles"] = [f"0x{h:04X}" for h in self.handles]
        if self.mtu:
            d["mtu"] = self.mtu
        if self.eatt_mtu:
            d["eatt_mtu"] = self.eatt_mtu
        if self.is_eatt:
            d["is_eatt"] = True
        return d


@dataclass
class PCAPAnalysis:
    """Results of PCAP analysis."""
    file_path: str = ""
    packet_count: int = 0
    att_packets: list[PacketInfo] = field(default_factory=list)
    read_multi_requests: list[PacketInfo] = field(default_factory=list)
    read_multi_responses: list[PacketInfo] = field(default_factory=list)
    mtu_exchanges: list[PacketInfo] = field(default_factory=list)
    eatt_connections: list[PacketInfo] = field(default_factory=list)
    negotiated_mtu: int = 0
    max_eatt_mtu: int = 0
    cve_40129_indicators: list[str] = field(default_factory=list)
    cve_35673_indicators: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "packet_count": self.packet_count,
            "att_packet_count": len(self.att_packets),
            "read_multi_requests": len(self.read_multi_requests),
            "read_multi_responses": len(self.read_multi_responses),
            "mtu_exchanges": len(self.mtu_exchanges),
            "eatt_connections": len(self.eatt_connections),
            "negotiated_mtu": self.negotiated_mtu,
            "max_eatt_mtu": self.max_eatt_mtu,
            "cve_40129_indicators": self.cve_40129_indicators,
            "cve_35673_indicators": self.cve_35673_indicators,
            "relevant_packets": [p.to_dict() for p in (
                self.read_multi_requests + self.read_multi_responses +
                self.mtu_exchanges + self.eatt_connections
            )],
            "errors": self.errors,
        }


class PCAPAnalyzer:
    """Analyze Bluetooth packet captures for CVE-relevant traffic."""

    def __init__(self):
        self._has_tshark = shutil.which("tshark") is not None

    def analyze(self, pcap_path: str) -> PCAPAnalysis:
        """Analyze a PCAP/BTSnoop file."""
        result = PCAPAnalysis(file_path=pcap_path)

        if not os.path.isfile(pcap_path):
            result.errors.append(f"File not found: {pcap_path}")
            return result

        handled = False
        try:
            with open(pcap_path, "rb") as fh:
                head = fh.read(16)
        except OSError as e:
            result.errors.append(f"Cannot read file: {e}")
            return result

        if head[:8] == BTSNOOP_MAGIC:
            handled = self._analyze_btsnoop(pcap_path, result)

        if not handled:
            if self._has_tshark:
                self._analyze_tshark(pcap_path, result)
            else:
                result.errors.append(
                    "Unsupported capture format and tshark is not installed; "
                    "install tshark or supply an Android BTSnoop (H4) log"
                )

        self._check_cve_indicators(result)
        return result

    def _analyze_tshark(self, pcap_path: str, result: PCAPAnalysis) -> None:
        """Use tshark for detailed PCAP analysis."""
        try:
            # Extract ATT layer packets
            proc = subprocess.run(
                [
                    "tshark", "-r", pcap_path,
                    "-Y", "btatt || btl2cap.cmd_code == 0x17",
                    "-T", "fields",
                    "-e", "frame.time_epoch",
                    "-e", "btatt.opcode",
                    "-e", "btatt.handle",
                    "-e", "btatt.client_rx_mtu",
                    "-e", "btatt.server_rx_mtu",
                    "-e", "btl2cap.cid",
                    "-e", "btl2cap.cmd_code",
                    "-e", "frame.len",
                    "-e", "btl2cap.option_mtu",
                    "-E", "separator=|",
                ],
                capture_output=True, text=True, timeout=30,
            )

            if proc.returncode != 0:
                result.errors.append(f"tshark error: {proc.stderr.strip()}")
                return

            for line in proc.stdout.strip().splitlines():
                parts = line.split("|")
                if len(parts) < 9:
                    continue

                pkt = PacketInfo()
                try:
                    pkt.timestamp = float(parts[0]) if parts[0] else 0.0
                except ValueError:
                    pass

                # ATT opcode
                if parts[1]:
                    try:
                        opcode = int(parts[1], 0)
                        pkt.att_opcode = opcode
                        pkt.att_opcode_name = ATT_OPCODE_NAMES.get(opcode, f"0x{opcode:02X}")
                    except ValueError:
                        pass

                # Handles
                if parts[2]:
                    for h in parts[2].split(","):
                        try:
                            pkt.handles.append(int(h.strip(), 0))
                        except ValueError:
                            pass

                # MTU (client request value, else server response value)
                mtu_value = parts[3] or parts[4]
                if mtu_value:
                    try:
                        pkt.mtu = int(mtu_value, 0)
                    except ValueError:
                        pass

                # L2CAP CID
                if parts[5]:
                    try:
                        pkt.l2cap_cid = int(parts[5], 0)
                        if pkt.l2cap_cid > L2CAP_ATT_CID:
                            pkt.is_eatt = True
                    except ValueError:
                        pass

                # L2CAP command code (for EATT)
                if parts[6]:
                    try:
                        cmd = int(parts[6], 0)
                        if cmd == L2CAP_CREDIT_BASED_CONN_REQ:
                            pkt.att_opcode_name = "L2CAP_CREDIT_BASED_CONN_REQ"
                            pkt.is_eatt = True
                            if parts[8]:
                                pkt.eatt_mtu = int(parts[8].split(",")[0], 0)
                                pkt.mtu = pkt.eatt_mtu
                    except ValueError:
                        pass

                try:
                    pkt.raw_length = int(parts[7]) if parts[7] else 0
                except ValueError:
                    pass

                result.packet_count += 1
                result.att_packets.append(pkt)

                # Categorize
                if pkt.att_opcode in (ATT_READ_MULTIPLE_REQ, ATT_READ_MULTIPLE_VARIABLE_REQ):
                    result.read_multi_requests.append(pkt)
                elif pkt.att_opcode in (ATT_READ_MULTIPLE_RSP, ATT_READ_MULTIPLE_VARIABLE_RSP):
                    result.read_multi_responses.append(pkt)
                elif pkt.att_opcode in (ATT_MTU_REQ, ATT_MTU_RSP):
                    result.mtu_exchanges.append(pkt)
                    if pkt.mtu and pkt.att_opcode == ATT_MTU_RSP:
                        result.negotiated_mtu = pkt.mtu
                elif pkt.eatt_mtu:
                    result.eatt_connections.append(pkt)
                    if pkt.eatt_mtu > result.max_eatt_mtu:
                        result.max_eatt_mtu = pkt.eatt_mtu

        except subprocess.TimeoutExpired:
            result.errors.append("tshark timed out")
        except FileNotFoundError:
            result.errors.append("tshark not found")

    def _analyze_btsnoop(self, path: str, result: PCAPAnalysis) -> bool:
        """Parse an Android BTSnoop (H4) log natively.

        Walks real HCI ACL -> L2CAP -> ATT framing instead of guessing from
        raw bytes. Returns False if the datalink type is not supported so the
        caller can fall back to tshark.
        """
        try:
            data = Path(path).read_bytes()
        except OSError as e:
            result.errors.append(f"Cannot read file: {e}")
            return True

        if len(data) < 16:
            result.errors.append("Truncated BTSnoop header")
            return True
        _version, datalink = struct.unpack(">II", data[8:16])
        if datalink != BTSNOOP_DATALINK_H4:
            result.errors.append(
                f"BTSnoop datalink {datalink} not supported natively"
            )
            return False

        eatt_cids: set[int] = set()
        off = 16
        while off + 24 <= len(data):
            _orig, incl, flags, _drops, ts_us = struct.unpack(
                ">IIIIq", data[off:off + 24]
            )
            off += 24
            payload = data[off:off + incl]
            off += incl
            if len(payload) < incl:
                result.errors.append("Truncated BTSnoop record")
                break

            result.packet_count += 1
            # H4 packet type 0x02 = HCI ACL data
            if len(payload) < 9 or payload[0] != 0x02:
                continue
            handle_flags, _dlen = struct.unpack("<HH", payload[1:5])
            if (handle_flags >> 12) & 0x3 == 0x1:
                continue  # continuation fragment: no L2CAP header
            l2_len, cid = struct.unpack("<HH", payload[5:9])
            body = payload[9:9 + l2_len]
            if not body:
                continue

            ts = (ts_us - BTSNOOP_EPOCH_DELTA_US) / 1e6
            direction = "RX" if flags & 0x1 else "TX"

            if cid in (L2CAP_SIGNALING_CID, L2CAP_LE_SIGNALING_CID):
                self._handle_l2cap_signaling(body, ts, direction, eatt_cids, result)
            elif cid == L2CAP_ATT_CID or cid in eatt_cids:
                self._handle_att(body, cid, ts, direction, result)
        return True

    def _handle_l2cap_signaling(
        self, body: bytes, ts: float, direction: str,
        eatt_cids: set[int], result: PCAPAnalysis,
    ) -> None:
        if len(body) < 4:
            return
        code, _ident, length = struct.unpack("<BBH", body[:4])
        args = body[4:4 + length]
        if code == L2CAP_CREDIT_BASED_CONN_REQ and len(args) >= 8:
            psm, mtu, _mps, _credits = struct.unpack("<HHHH", args[:8])
            scids = struct.unpack(f"<{(len(args) - 8) // 2}H", args[8:8 + (len(args) - 8) // 2 * 2])
            eatt_cids.update(scids)
            pkt = PacketInfo(
                timestamp=ts, direction=direction,
                att_opcode_name="L2CAP_CREDIT_BASED_CONN_REQ",
                raw_length=len(body), mtu=mtu, eatt_mtu=mtu, is_eatt=True,
                raw_hex=body[:16].hex(),
            )
            result.att_packets.append(pkt)
            result.eatt_connections.append(pkt)
            result.max_eatt_mtu = max(result.max_eatt_mtu, mtu)
        elif code == L2CAP_CREDIT_BASED_CONN_RSP and len(args) >= 8:
            n = (len(args) - 8) // 2
            eatt_cids.update(struct.unpack(f"<{n}H", args[8:8 + n * 2]))

    def _handle_att(
        self, body: bytes, cid: int, ts: float, direction: str,
        result: PCAPAnalysis,
    ) -> None:
        opcode = body[0]
        if opcode not in ATT_OPCODE_NAMES:
            return
        pkt = PacketInfo(
            timestamp=ts, direction=direction, l2cap_cid=cid,
            att_opcode=opcode, att_opcode_name=ATT_OPCODE_NAMES[opcode],
            raw_length=len(body), is_eatt=cid != L2CAP_ATT_CID,
            raw_hex=body[:16].hex(),
        )
        if opcode in (ATT_READ_MULTIPLE_REQ, ATT_READ_MULTIPLE_VARIABLE_REQ):
            n = (len(body) - 1) // 2
            pkt.handles = list(struct.unpack(f"<{n}H", body[1:1 + n * 2]))
            result.read_multi_requests.append(pkt)
        elif opcode in (ATT_READ_MULTIPLE_RSP, ATT_READ_MULTIPLE_VARIABLE_RSP):
            result.read_multi_responses.append(pkt)
        elif opcode in (ATT_MTU_REQ, ATT_MTU_RSP) and len(body) >= 3:
            pkt.mtu = struct.unpack("<H", body[1:3])[0]
            result.mtu_exchanges.append(pkt)
            if opcode == ATT_MTU_RSP:
                result.negotiated_mtu = pkt.mtu
        result.att_packets.append(pkt)

    def _check_cve_indicators(self, result: PCAPAnalysis) -> None:
        """Flag traffic patterns that match the CVE trigger conditions.

        Only conditions that actually relate to the bugs are reported; normal
        Read Multiple or EATT usage is not an indicator by itself.
        """
        # CVE-2023-40129: Read Multiple Variable Length request spanning
        # several handles (the response builder is where the underflow lives)
        for pkt in result.read_multi_requests:
            if pkt.att_opcode == ATT_READ_MULTIPLE_VARIABLE_REQ and len(pkt.handles) >= 3:
                result.cve_40129_indicators.append(
                    f"Read Multiple Variable Length request with "
                    f"{len(pkt.handles)} handles at t={pkt.timestamp:.3f}"
                )

        # CVE-2023-35673: EATT connection requesting an MTU above the
        # Bluetooth spec maximum of 517 bytes
        for pkt in result.eatt_connections:
            if pkt.eatt_mtu > EATT_SPEC_MAX_MTU:
                result.cve_35673_indicators.append(
                    f"EATT connection request with MTU={pkt.eatt_mtu} "
                    f"(0x{pkt.eatt_mtu:04X}) exceeds spec maximum "
                    f"{EATT_SPEC_MAX_MTU} at t={pkt.timestamp:.3f}"
                )
