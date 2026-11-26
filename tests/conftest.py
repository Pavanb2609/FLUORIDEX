"""Test setup: isolate the database and reports from real data."""
import os
import struct
import tempfile
from pathlib import Path

# Must be set before fluoridex.config is imported anywhere.
_TMP = Path(tempfile.mkdtemp(prefix="fluoridex-tests-"))
os.environ["FLUORIDEX_DB"] = str(_TMP / "test.db")
os.environ["FLUORIDEX_REPORTS_DIR"] = str(_TMP / "reports")

import pytest  # noqa: E402

BTSNOOP_EPOCH_DELTA_US = 0x00E03AB44A676000


def _acl(cid: int, body: bytes) -> bytes:
    l2 = struct.pack("<HH", len(body), cid) + body
    return b"\x02" + struct.pack("<HH", 0x0040, len(l2)) + l2


def _record(payload: bytes, received: bool = False, t: float = 1.0) -> bytes:
    ts = int(t * 1e6) + BTSNOOP_EPOCH_DELTA_US
    return struct.pack(">IIIIq", len(payload), len(payload), int(received), 0, ts) + payload


@pytest.fixture
def btsnoop():
    """Factory building BTSnoop H4 files from simple packet descriptions."""

    def make(path: Path, packets: list[bytes]) -> Path:
        data = b"btsnoop\x00" + struct.pack(">II", 1, 1002)
        data += b"".join(_record(p, t=1.0 + i) for i, p in enumerate(packets))
        path.write_bytes(data)
        return path

    make.att = lambda body: _acl(4, body)
    make.signaling = lambda body: _acl(5, body)
    return make


@pytest.fixture
def credit_conn_req():
    """L2CAP LE credit-based connection request (EATT, PSM 0x27)."""

    def make(mtu: int, scids=(0x0040,)) -> bytes:
        args = struct.pack("<HHHH", 0x0027, mtu, 64, 10) + struct.pack(f"<{len(scids)}H", *scids)
        return struct.pack("<BBH", 0x17, 1, len(args)) + args

    return make
