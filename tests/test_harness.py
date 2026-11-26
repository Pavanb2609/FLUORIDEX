import shutil

import pytest

from fluoridex.reproduction.harness_builder import HarnessBuilder

pytestmark = pytest.mark.skipif(not shutil.which("gcc"), reason="gcc not installed")


def test_c_harness_builds_and_passes():
    b = HarnessBuilder()
    results = b.run_all()
    assert len(results) == 3
    for r in results:
        assert r.failed == 0 and r.passed > 0, r.output


def test_asan_catches_the_vulnerable_path():
    b = HarnessBuilder()
    ok, out = b.build(asan=True)
    assert ok, out
    results = b.run_all(asan=True)
    assert any("heap-buffer-overflow" in (r.asan_output or r.output) for r in results)
