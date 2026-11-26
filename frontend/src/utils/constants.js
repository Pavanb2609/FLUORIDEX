export const API_BASE = "/api";

export const STATUSES = {
  CONFIRMED_VULNERABLE: {
    label: "CONFIRMED VULNERABLE",
    color: "bg-red-500/20 text-red-400 border-red-500/30",
    dot: "bg-red-500",
  },
  POTENTIALLY_VULNERABLE: {
    label: "POTENTIALLY VULNERABLE",
    color: "bg-orange-500/20 text-orange-400 border-orange-500/30",
    dot: "bg-orange-500",
  },
  PATCHED: {
    label: "PATCHED",
    color: "bg-green-500/20 text-green-400 border-green-500/30",
    dot: "bg-green-500",
  },
  NOT_AFFECTED: {
    label: "NOT AFFECTED",
    color: "bg-gray-500/20 text-gray-400 border-gray-500/30",
    dot: "bg-gray-500",
  },
  INCONCLUSIVE: {
    label: "INCONCLUSIVE",
    color: "bg-yellow-500/20 text-yellow-400 border-yellow-500/30",
    dot: "bg-yellow-500",
  },
};

export const CVE_DATA = {
  "CVE-2023-40129": {
    id: "CVE-2023-40129",
    severity: "Critical",
    cvss: 8.8,
    type: "RCE",
    bulletin: "October 2023",
    cwe: "CWE-787",
    rootCause: "Integer underflow in uint16_t arithmetic",
    function: "build_read_multi_rsp()",
    file: "gatt_sr.cc",
    affectedVersions: ["12", "12L", "13"],
    description:
      "Out-of-bounds write due to heap buffer overflow in GATT Read Multiple Variable Length response construction. Integer underflow in truncation logic causes ~64KB memcpy overflow.",
    patchCommit: "c0151aa3ba76c785b32c7f9d16c98febe53017b1",
    bugId: "A-273874525",
  },
  "CVE-2023-35673": {
    id: "CVE-2023-35673",
    severity: "Critical",
    cvss: 8.8,
    type: "RCE",
    bulletin: "September 2023",
    cwe: "CWE-190",
    rootCause: "Integer overflow via malicious EATT TX MTU",
    function: "build_read_multi_rsp()",
    file: "gatt_sr.cc",
    affectedVersions: ["11", "12", "12L", "13"],
    description:
      "Out-of-bounds write due to integer overflow when EATT TX MTU is set to a large value by a remote peer, causing uint16_t size tracking variables to wrap around.",
    patchCommit: "8770c07c102c7fdc74626dc717acc8f6dd1c92cc",
    bugId: "A-273966636",
  },
};

export const MODES = [
  { value: "full", label: "Full Assessment", description: "Discovery + Analysis + Reproduction" },
  { value: "discovery", label: "Discovery Only", description: "Bluetooth scanning and fingerprinting" },
  { value: "analysis", label: "Source Analysis", description: "AOSP code and patch analysis" },
  { value: "reproduction", label: "Reproduction", description: "Local harness testing only" },
];

export const MOCK_SOURCE_FILES = [
  {
    path: "system/stack/gatt/gatt_sr.cc",
    vulnerabilities: ["CVE-2023-40129", "CVE-2023-35673"],
    function: "build_read_multi_rsp",
  },
  {
    path: "system/stack/eatt/eatt.h",
    vulnerabilities: ["CVE-2023-35673"],
    function: "EattChannel",
  },
  {
    path: "system/stack/eatt/eatt_impl.h",
    vulnerabilities: ["CVE-2023-35673"],
    function: "eatt_impl",
  },
];

export const MOCK_VULNERABLE_CODE = `// system/stack/gatt/gatt_sr.cc — build_read_multi_rsp() [VULNERABLE]
// Lines ~580-620 (Android 13, pre-patch)

static tGATT_STATUS build_read_multi_rsp(tGATT_SR_CMD* p_cmd,
                                          BT_HDR* p_buf,
                                          uint16_t mtu) {
  uint16_t ii;
  uint16_t total_len, len;
  uint8_t* p;
  bool is_overflow = false;

  for (ii = 0; ii < p_cmd->multi_req.num_handles; ii++) {
    tGATT_STATUS status = read_attr_value(
        p_cmd->multi_req.handles[ii], &p_cmd->attr_value, false);

    if (status != GATT_SUCCESS) return status;

    len = p_cmd->attr_value.len;  // attribute value length

    // Calculate total response length
    total_len = p_buf->len + p_cmd->attr_value.len;

    if (p_cmd->multi_req.variable_len) {
      total_len += 2;  // +2 for length prefix
    }

    // >>> VULNERABILITY (CVE-2023-40129) <<<
    // When total_len > mtu, attempt to truncate.
    // The subtraction does NOT account for the +2 added above.
    // If (total_len - mtu) > attr_value.len, uint16_t underflows!
    if (total_len > mtu) {
      len = p_cmd->attr_value.len - (total_len - mtu);  // UNDERFLOW!
      is_overflow = true;
    }

    if (p_cmd->multi_req.variable_len) {
      UINT16_TO_STREAM(p, len);
    }

    // memcpy with underflowed len (~0xFFFE = 65534 bytes)
    // causes massive heap buffer overflow
    ARRAY_TO_STREAM(p, p_cmd->attr_value.value, len);

    if (is_overflow) break;
  }

  return GATT_SUCCESS;
}`;

export const MOCK_PATCHED_CODE = `// system/stack/gatt/gatt_sr.cc — build_read_multi_rsp() [PATCHED]
// After commit c0151aa3 (October 2023)

static tGATT_STATUS build_read_multi_rsp(tGATT_SR_CMD* p_cmd,
                                          BT_HDR* p_buf,
                                          uint16_t mtu) {
  size_t ii;
  size_t total_len;
  uint16_t len;
  uint8_t* p;
  bool is_overflow = false;

  for (ii = 0; ii < p_cmd->multi_req.num_handles; ii++) {
    tGATT_STATUS status = read_attr_value(
        p_cmd->multi_req.handles[ii], &p_cmd->attr_value, false);

    if (status != GATT_SUCCESS) return status;

    len = p_cmd->attr_value.len;

    // Use size_t for intermediate calculation — no overflow
    total_len = (size_t)p_buf->len + (size_t)p_cmd->attr_value.len;

    if (p_cmd->multi_req.variable_len) {
      total_len += 2;
    }

    // >>> FIX: Proper bounds check before subtraction <<<
    if (total_len > mtu) {
      size_t excess = total_len - mtu;
      if (excess >= (size_t)p_cmd->attr_value.len) {
        // Cannot fit any part of this attribute — stop
        break;
      }
      len = p_cmd->attr_value.len - (uint16_t)excess;
      is_overflow = true;
    }

    if (p_cmd->multi_req.variable_len) {
      UINT16_TO_STREAM(p, len);
    }

    ARRAY_TO_STREAM(p, p_cmd->attr_value.value, len);

    if (is_overflow) break;
  }

  return GATT_SUCCESS;
}`;
