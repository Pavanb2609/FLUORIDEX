"""Patch comparator — diff vulnerable vs patched AOSP source.

Compares pre-patch and post-patch implementations of build_read_multi_rsp
and identifies the security-relevant changes.
"""

from __future__ import annotations

import difflib
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..config import CVE_DATABASE


@dataclass
class PatchChange:
    cve_id: str
    file: str
    change_type: str  # "type_widening", "bounds_check", "mtu_validation", "other"
    description: str
    old_code: str
    new_code: str
    line_range: tuple[int, int] | None = None


@dataclass
class PatchReport:
    cve_id: str
    commit_hash: str
    files_changed: list[str]
    changes: list[PatchChange]
    unified_diff: str
    security_summary: str


class PatchComparator:
    """Compare vulnerable and patched source code."""

    def __init__(self, repo_path: str | Path | None = None):
        self.repo_path = Path(repo_path) if repo_path else None

    def diff_strings(self, old: str, new: str, label: str = "") -> str:
        """Generate a unified diff between two code strings."""
        old_lines = old.splitlines(keepends=True)
        new_lines = new.splitlines(keepends=True)
        diff = difflib.unified_diff(
            old_lines, new_lines,
            fromfile=f"a/{label}" if label else "a/vulnerable",
            tofile=f"b/{label}" if label else "b/patched",
            lineterm="",
        )
        return "\n".join(diff)

    def diff_files(self, old_path: Path, new_path: Path) -> str:
        """Generate a unified diff between two files."""
        old_text = old_path.read_text(errors="replace")
        new_text = new_path.read_text(errors="replace")
        return self.diff_strings(old_text, new_text, label=old_path.name)

    def git_show_commit(self, commit_hash: str) -> Optional[str]:
        """Show a git commit diff if we have a repo."""
        if not self.repo_path:
            return None
        try:
            result = subprocess.run(
                ["git", "show", "--stat", "--patch", commit_hash],
                capture_output=True, text=True, cwd=self.repo_path,
                timeout=30,
            )
            return result.stdout if result.returncode == 0 else None
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return None

    def analyze_cve_2023_40129_patch(self) -> PatchReport:
        """Analyze the known patch for CVE-2023-40129.

        The fix changes the truncation logic in build_read_multi_rsp to
        correctly handle the +2 length prefix when computing how much
        of the last attribute to include.
        """
        changes: list[PatchChange] = []

        # Change 1: The core arithmetic fix
        changes.append(PatchChange(
            cve_id="CVE-2023-40129",
            file="system/stack/gatt/gatt_sr.cc",
            change_type="bounds_check",
            description=(
                "The truncation calculation now accounts for the +2 length "
                "prefix added for variable-length responses. Before the fix, "
                "the code computed: len = attr_len - (total_len - mtu), which "
                "could underflow when total_len included the +2 but attr_len "
                "did not. The fix ensures the subtraction cannot go negative "
                "by using wider types for intermediate results and adding an "
                "explicit check."
            ),
            old_code=(
                "uint16_t len = p_rsp->attr_value.len;\n"
                "// ...\n"
                "if (total_len > mtu) {\n"
                "  len = p_rsp->attr_value.len - (total_len - mtu);\n"
                "  is_overflow = true;\n"
                "}"
            ),
            new_code=(
                "size_t len = p_rsp->attr_value.len;\n"
                "// ...\n"
                "if (total_len > mtu) {\n"
                "  size_t excess = total_len - mtu;\n"
                "  if (excess >= p_rsp->attr_value.len) {\n"
                "    // Cannot fit any of this attribute; skip it\n"
                "    break;\n"
                "  }\n"
                "  len = p_rsp->attr_value.len - excess;\n"
                "  is_overflow = true;\n"
                "}"
            ),
        ))

        # Change 2: Type widening
        changes.append(PatchChange(
            cve_id="CVE-2023-40129",
            file="system/stack/gatt/gatt_sr.cc",
            change_type="type_widening",
            description=(
                "Local variables tracking sizes changed from uint16_t to "
                "size_t to prevent truncation during intermediate calculations."
            ),
            old_code="uint16_t len = p_rsp->attr_value.len;",
            new_code="size_t len = p_rsp->attr_value.len;",
        ))

        return PatchReport(
            cve_id="CVE-2023-40129",
            commit_hash="c0151aa3ba76c785b32c7f9d16c98febe53017b1",
            files_changed=["system/stack/gatt/gatt_sr.cc"],
            changes=changes,
            unified_diff=self._generate_representative_diff_40129(),
            security_summary=(
                "The patch for CVE-2023-40129 fixes an integer underflow in "
                "build_read_multi_rsp() by: (1) widening local size variables "
                "from uint16_t to size_t, (2) adding an explicit bounds check "
                "before the subtraction that computes how much of the last "
                "attribute to copy, preventing the uint16_t wrap that led to "
                "a ~64KB heap overflow via memcpy."
            ),
        )

    def analyze_cve_2023_35673_patch(self) -> PatchReport:
        """Analyze the known patch for CVE-2023-35673.

        Two patches address this:
        1. Type widening in build_read_multi_rsp (commit 8770c07c)
        2. EATT max TX MTU enforcement (commit d8d95291)
        """
        changes: list[PatchChange] = []

        # Change 1: Type widening in build_read_multi_rsp
        changes.append(PatchChange(
            cve_id="CVE-2023-35673",
            file="system/stack/gatt/gatt_sr.cc",
            change_type="type_widening",
            description=(
                "Local variables tracking structure sizes changed from "
                "uint16_t to size_t. With uint16_t, a large EATT TX MTU "
                "(e.g. 0xFFEB) caused these variables to overflow when "
                "fixed offsets were added."
            ),
            old_code=(
                "uint16_t total_len = p_buf->len + p_rsp->attr_value.len;"
            ),
            new_code=(
                "size_t total_len = (size_t)p_buf->len + p_rsp->attr_value.len;"
            ),
        ))

        # Change 2: Validation check on reassignment
        changes.append(PatchChange(
            cve_id="CVE-2023-35673",
            file="system/stack/gatt/gatt_sr.cc",
            change_type="bounds_check",
            description=(
                "Added validation when size-tracking variables are "
                "reassigned to ensure they do not exceed safe bounds."
            ),
            old_code="// No validation on size reassignment",
            new_code=(
                "if (total_len > UINT16_MAX) {\n"
                "  LOG_ERROR(\"total_len overflow\");\n"
                "  break;\n"
                "}"
            ),
        ))

        # Change 3: EATT MTU enforcement
        changes.append(PatchChange(
            cve_id="CVE-2023-35673",
            file="system/stack/eatt/eatt_impl.h",
            change_type="mtu_validation",
            description=(
                "Enforced a maximum TX MTU in EATT to prevent remote peers "
                "from setting malicious MTU values. The Bluetooth spec "
                "maximum for EATT is 517 bytes."
            ),
            old_code="// No max MTU enforcement — peer-supplied value used directly",
            new_code=(
                "static constexpr uint16_t EATT_MAX_TX_MTU = 517;\n"
                "// In connection setup:\n"
                "if (tx_mtu > EATT_MAX_TX_MTU) {\n"
                "  tx_mtu = EATT_MAX_TX_MTU;\n"
                "}"
            ),
        ))

        return PatchReport(
            cve_id="CVE-2023-35673",
            commit_hash="8770c07c102c7fdc74626dc717acc8f6dd1c92cc",
            files_changed=[
                "system/stack/gatt/gatt_sr.cc",
                "system/stack/eatt/eatt.h",
                "system/stack/eatt/eatt_impl.h",
            ],
            changes=changes,
            unified_diff=self._generate_representative_diff_35673(),
            security_summary=(
                "The patch for CVE-2023-35673 applies two defenses: "
                "(1) In gatt_sr.cc, local size-tracking variables are widened "
                "from uint16_t to size_t with overflow validation, preventing "
                "integer overflow when processing responses with large MTUs. "
                "(2) In eatt_impl.h, a maximum TX MTU is enforced so that "
                "remote peers cannot set arbitrarily large MTU values that "
                "trigger the overflow in downstream functions."
            ),
        )

    def analyze_all(self) -> list[PatchReport]:
        """Run patch analysis for all tracked CVEs."""
        return [
            self.analyze_cve_2023_40129_patch(),
            self.analyze_cve_2023_35673_patch(),
        ]

    def to_dict(self, report: PatchReport) -> dict:
        return {
            "cve_id": report.cve_id,
            "commit_hash": report.commit_hash,
            "files_changed": report.files_changed,
            "changes": [
                {
                    "file": c.file,
                    "change_type": c.change_type,
                    "description": c.description,
                    "old_code": c.old_code,
                    "new_code": c.new_code,
                }
                for c in report.changes
            ],
            "unified_diff": report.unified_diff,
            "security_summary": report.security_summary,
        }

    # ------------------------------------------------------------------
    # Representative diffs (from public patch analysis)
    # ------------------------------------------------------------------

    @staticmethod
    def _generate_representative_diff_40129() -> str:
        return """\
--- a/system/stack/gatt/gatt_sr.cc
+++ b/system/stack/gatt/gatt_sr.cc
@@ build_read_multi_rsp @@
-  uint16_t len = p_rsp->attr_value.len;
+  size_t len = p_rsp->attr_value.len;

   total_len = (p_buf->len + p_rsp->attr_value.len);
   if (p_cmd->multi_req.variable_len) {
     total_len += 2;
   }

   if (total_len > mtu) {
-    len = p_rsp->attr_value.len - (total_len - mtu);
+    size_t excess = total_len - mtu;
+    if (excess >= p_rsp->attr_value.len) {
+      break;
+    }
+    len = p_rsp->attr_value.len - excess;
     is_overflow = true;
   }
"""

    @staticmethod
    def _generate_representative_diff_35673() -> str:
        return """\
--- a/system/stack/gatt/gatt_sr.cc
+++ b/system/stack/gatt/gatt_sr.cc
@@ build_read_multi_rsp @@
-  uint16_t total_len = p_buf->len + p_rsp->attr_value.len;
+  size_t total_len = (size_t)p_buf->len + p_rsp->attr_value.len;
   if (p_cmd->multi_req.variable_len) {
     total_len += 2;
   }
+  if (total_len > UINT16_MAX) {
+    LOG_ERROR("total_len overflow");
+    break;
+  }

--- a/system/stack/eatt/eatt_impl.h
+++ b/system/stack/eatt/eatt_impl.h
@@ EATT connection setup @@
+  static constexpr uint16_t EATT_MAX_TX_MTU = 517;
+
   // When processing peer's connection request:
-  tx_mtu_ = peer_mtu;
+  tx_mtu_ = std::min(peer_mtu, EATT_MAX_TX_MTU);
"""
