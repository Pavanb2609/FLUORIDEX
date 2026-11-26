"""Tests for the gated live-trigger module.

What's real here, not mocked: _require_root() is exercised for real (this
test process is not root in CI/dev containers, same as the sandbox this was
built in), and find_acl_handle() really shells out to hcitool. What's
necessarily out of scope here: actually opening a raw HCI socket and sending
to a real device — that needs root and a connected target, neither of which
exist in a test environment, and is exactly what the module docstring flags
as unverified.
"""
import os

import pytest

from fluoridex.exploitation.live_trigger import (
    TriggerError,
    find_acl_handle,
    is_still_connected,
    plan_trigger,
    run_trigger,
    save_evidence,
)


def test_plan_is_pure_and_never_sends_anything(monkeypatch):
    def _no_sockets(*a, **k):
        raise AssertionError("plan_trigger must never open a socket")

    monkeypatch.setattr("socket.socket", _no_sockets)
    plan = plan_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF")
    assert plan.frames and all(isinstance(f[1], bytes) for f in plan.frames)


def test_plan_40129_default_handles_flagged_as_placeholder():
    plan = plan_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF")
    assert any("placeholder" in c for c in plan.caveats)


def test_plan_40129_custom_handles_not_flagged():
    plan = plan_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", handles=[0x10, 0x12])
    assert not plan.caveats


def test_plan_35673_rejects_spec_compliant_mtu():
    with pytest.raises(TriggerError):
        plan_trigger("CVE-2023-35673", "AA:BB:CC:DD:EE:FF", mtu=500)


def test_plan_unknown_cve():
    with pytest.raises(TriggerError):
        plan_trigger("CVE-9999-00000", "AA:BB:CC:DD:EE:FF")


def test_dry_run_is_the_default_and_sends_nothing():
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=False, confirmed=False)
    assert not result.executed
    assert result.frames_sent == []
    assert "Dry run" in result.error


def test_execute_without_confirmed_is_still_a_dry_run():
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=True, confirmed=False)
    assert not result.executed


def test_execute_refuses_without_root():
    assert os.geteuid() != 0, "this test assumes it is not running as root"
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=True, confirmed=True)
    assert not result.executed
    assert "root" in result.error.lower()
    assert result.frames_sent == []  # confirms nothing was sent before the refusal


def test_find_acl_handle_raises_when_not_connected():
    # This MAC is never going to show up in a real `hcitool con` on this box.
    with pytest.raises(TriggerError):
        find_acl_handle("00:00:00:00:00:00")


def test_is_still_connected_false_for_unconnected_device():
    assert is_still_connected("00:00:00:00:00:00") is False


def test_save_evidence_writes_a_readable_record(tmp_path):
    plan = plan_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF")
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=False, confirmed=False)
    path = save_evidence(result, plan, tmp_path)
    assert path.exists()
    assert "proof_strength" in path.read_text()


def test_proof_strength_reflects_what_actually_happened():
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=False, confirmed=False)
    assert "not sent" in result.proof_strength


def test_save_evidence_restores_sudo_invoking_users_ownership(tmp_path, monkeypatch):
    import os

    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("SUDO_GID", str(os.getgid()))
    calls = []
    monkeypatch.setattr("os.chown", lambda path, uid, gid: calls.append((path, uid, gid)))

    plan = plan_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF")
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=False, confirmed=False)
    save_evidence(result, plan, tmp_path)

    assert len(calls) == 1
    assert calls[0][1:] == (os.getuid(), os.getgid())


def test_save_evidence_without_sudo_env_does_not_chown(tmp_path, monkeypatch):
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    calls = []
    monkeypatch.setattr("os.chown", lambda *a: calls.append(a))

    plan = plan_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF")
    result = run_trigger("CVE-2023-40129", "AA:BB:CC:DD:EE:FF", execute=False, confirmed=False)
    save_evidence(result, plan, tmp_path)

    assert calls == []


def test_compute_precise_mtu_guarantees_the_underflow():
    from fluoridex.analysis.integer_analyzer import IntegerVulnAnalyzer
    from fluoridex.exploitation.live_trigger import compute_precise_mtu

    # Real-looking recon data: a few short standard characteristics plus one
    # longer one last (the one that gets truncated/underflowed).
    handles = [(0x03, 2), (0x05, 8), (0x07, 20)]
    mtu = compute_precise_mtu(handles)

    analyzer = IntegerVulnAnalyzer()
    result = analyzer.simulate_cve_2023_40129(
        mtu=mtu, attr_lengths=[h[1] for h in handles], variable_len=True,
    )
    assert result.is_underflow, result.detail


def test_compute_precise_mtu_needs_at_least_two_handles():
    from fluoridex.exploitation.live_trigger import compute_precise_mtu

    with pytest.raises(ValueError):
        compute_precise_mtu([(0x03, 2)])


def test_compute_precise_mtu_works_for_varied_real_lengths():
    from fluoridex.analysis.integer_analyzer import IntegerVulnAnalyzer
    from fluoridex.exploitation.live_trigger import compute_precise_mtu

    analyzer = IntegerVulnAnalyzer()
    for lengths in ([1, 1], [5, 3, 40], [247, 247, 247, 1]):
        handles = [(i + 1, l) for i, l in enumerate(lengths)]
        mtu = compute_precise_mtu(handles)
        result = analyzer.simulate_cve_2023_40129(mtu=mtu, attr_lengths=lengths, variable_len=True)
        assert result.is_underflow, (lengths, mtu, result.detail)


def test_hci_filter_struct_matches_the_real_kernel_header_size():
    # Regression: struct hci_filter is 14 bytes of fields but the compiler
    # pads it to 16 (confirmed by compiling a tiny C program against the
    # real /usr/include/bluetooth/hci.h, not assumed) -- setsockopt rejects
    # anything else with EINVAL.
    import struct

    from fluoridex.exploitation.live_trigger import _enable_acl_data_delivery

    class _FakeSocket:
        def setsockopt(self, level, optname, value):
            self.level, self.optname, self.value = level, optname, value

    sock = _FakeSocket()
    _enable_acl_data_delivery(sock)
    assert len(sock.value) == 16
