/*
 * test_cve_2023_35673.c
 *
 * Test driver for CVE-2023-35673: integer overflow in build_read_multi_rsp()
 * via large EATT TX MTU.
 *
 * The scenario: A BLE peer sends L2CAP_CMD_CREDIT_BASED_CONN_REQ with
 * mtu=0xFFEB.  Local uint16_t size-tracking variables overflow when
 * the +2 length prefix is added.
 *
 * Example with mtu=0xFFEB and a single attribute of len=20:
 *   total_len = (uint16_t)(p_buf->len + attr_len + 2)
 *   If p_buf->len is large enough, the uint16_t addition wraps past 0xFFFF.
 *   The wrapped total_len < mtu, so the guard (total_len > mtu) is bypassed.
 *   The full attr_len is then memcpy'd without truncation.
 *
 * More directly: accumulating many attributes in a uint16_t len tracker
 * eventually wraps, and subsequent size checks using the wrapped value are wrong.
 */

#include "gatt_types.h"

extern BT_HDR *build_read_multi_rsp_vulnerable(
    const tGATT_VALUE attrs[], uint16_t num_attrs,
    uint16_t mtu, bool variable_len, harness_output_t *out);

extern BT_HDR *build_read_multi_rsp_patched(
    const tGATT_VALUE attrs[], uint16_t num_attrs,
    uint16_t mtu, bool variable_len, harness_output_t *out);

static int tests_passed = 0;
static int tests_failed = 0;

static void report(const char *name, bool pass) {
    if (pass) {
        printf("  [PASS] %s\n", name);
        tests_passed++;
    } else {
        printf("  [FAIL] %s\n", name);
        tests_failed++;
    }
}

/*
 * Test 1: Demonstrate uint16_t overflow arithmetic.
 *
 * With mtu=0xFFEB (65515), variable_len=true:
 *   Suppose p_buf->len has accumulated to 0xFFF0 (unrealistic in real use
 *   but demonstrates the arithmetic — in practice the attacker controls
 *   the MTU and fills the buffer via many small reads).
 *
 *   total_len = (uint16_t)(0xFFF0 + 20 + 2) = (uint16_t)(0x10006) = 0x0006
 *   0x0006 > 0xFFEB?  NO → guard bypassed
 *
 * This shows how uint16_t overflow in total_len skips the bounds check.
 */
static void test_overflow_arithmetic(void) {
    printf("\n=== CVE-2023-35673: Integer Overflow Arithmetic ===\n\n");

    /* Demonstrate the pure arithmetic */
    uint16_t mtu = 0xFFEB;
    uint16_t buf_len = 0xFFF0;
    uint16_t attr_len = 20;

    /* Vulnerable: uint16_t arithmetic */
    uint16_t total_len_u16 = (uint16_t)(buf_len + attr_len + 2);
    bool guard_bypassed_u16 = !(total_len_u16 > mtu);

    /* Fixed: size_t arithmetic */
    size_t total_len_safe = (size_t)buf_len + (size_t)attr_len + 2;
    bool guard_bypassed_safe = !(total_len_safe > (size_t)mtu);

    printf("  Input values:\n");
    printf("    mtu      = 0x%04X (%u)\n", mtu, mtu);
    printf("    buf_len  = 0x%04X (%u)\n", buf_len, buf_len);
    printf("    attr_len = %u\n", attr_len);
    printf("\n");
    printf("  uint16_t arithmetic (VULNERABLE):\n");
    printf("    total_len = (uint16_t)(0x%04X + %u + 2) = 0x%04X (%u)\n",
           buf_len, attr_len, total_len_u16, total_len_u16);
    printf("    total_len > mtu? %s → guard %s\n",
           total_len_u16 > mtu ? "YES" : "NO",
           guard_bypassed_u16 ? "BYPASSED" : "triggered");
    printf("\n");
    printf("  size_t arithmetic (PATCHED):\n");
    printf("    total_len = %zu (0x%zX)\n", total_len_safe, total_len_safe);
    printf("    total_len > mtu? %s → guard %s\n",
           total_len_safe > (size_t)mtu ? "YES" : "NO",
           guard_bypassed_safe ? "BYPASSED" : "triggered");
    printf("\n");

    report("uint16_t total_len overflows to small value",
           total_len_u16 < 100);
    report("Overflow bypasses the size guard",
           guard_bypassed_u16);
    report("size_t total_len does not overflow",
           total_len_safe > (size_t)mtu);
    report("size_t guard correctly triggers",
           !guard_bypassed_safe);
}

/*
 * Test 2: Patched version rejects oversized EATT MTU.
 */
static void test_mtu_rejection(void) {
    printf("\n=== CVE-2023-35673: Patched MTU Rejection ===\n\n");

    tGATT_VALUE attrs[1];
    attrs[0].handle = 0x0001;
    attrs[0].len = 20;
    memset(attrs[0].value, 0x43, 20);

    uint16_t bad_mtu = 0xFFEB;

    harness_output_t pout;
    BT_HDR *pbuf = build_read_multi_rsp_patched(attrs, 1, bad_mtu, true, &pout);

    printf("  Patched function with MTU=0x%04X:\n", bad_mtu);
    printf("    Status: %d (expected %d = MTU_REJECTED)\n",
           pout.status, HARNESS_MTU_REJECTED);
    printf("\n");

    report("Patched version rejects MTU > GATT_MAX_MTU",
           pout.status == HARNESS_MTU_REJECTED);

    free(pbuf);
}

/*
 * Test 3: Patched version works with legitimate large MTU.
 */
static void test_legitimate_large_mtu(void) {
    printf("\n=== CVE-2023-35673: Legitimate Large MTU (517) ===\n\n");

    tGATT_VALUE attrs[2];
    for (int i = 0; i < 2; i++) {
        attrs[i].handle = (uint16_t)(0x0001 + i);
        attrs[i].len = 200;
        memset(attrs[i].value, 0x44, 200);
    }

    uint16_t mtu = GATT_MAX_MTU;  /* 517 — largest valid MTU */

    harness_output_t pout;
    BT_HDR *pbuf = build_read_multi_rsp_patched(attrs, 2, mtu, true, &pout);

    /* 1 + 2*(200+2) = 405, fits in 517 */
    printf("  Patched function with MTU=%u:\n", mtu);
    printf("    Status       : %d\n", pout.status);
    printf("    p_buf->len   : %u\n", pbuf->len);
    printf("    Total written: %zu\n", pout.total_written);
    printf("\n");

    report("Legitimate MTU=517 is accepted",
           pout.status == HARNESS_OK);
    report("Both attributes fit in buffer",
           pout.total_written == 400);
    report("Buffer len is correct (1 + 2*(200+2) = 405)",
           pbuf->len == 405);

    free(pbuf);
}

/*
 * Test 4: Show the range of dangerous EATT MTU values.
 */
static void test_mtu_boundary(void) {
    printf("\n=== CVE-2023-35673: MTU Boundary Values ===\n\n");

    tGATT_VALUE attrs[1];
    attrs[0].handle = 0x0001;
    attrs[0].len = 10;
    memset(attrs[0].value, 0x45, 10);

    uint16_t test_mtus[] = {23, 100, 517, 518, 1000, 0x7FFF, 0xFFEB, 0xFFFF};
    int num_tests = sizeof(test_mtus) / sizeof(test_mtus[0]);

    for (int i = 0; i < num_tests; i++) {
        harness_output_t pout;
        BT_HDR *pbuf = build_read_multi_rsp_patched(attrs, 1, test_mtus[i], true, &pout);

        bool should_reject = test_mtus[i] > GATT_MAX_MTU;
        bool was_rejected = (pout.status == HARNESS_MTU_REJECTED);

        char name[128];
        snprintf(name, sizeof(name), "MTU=0x%04X (%5u) → %s",
                 test_mtus[i], test_mtus[i],
                 should_reject ? "REJECTED" : "ACCEPTED");
        report(name, was_rejected == should_reject);

        free(pbuf);
    }
}

int main(void) {
    printf("============================================================\n");
    printf("  CVE-2023-35673 Test Suite\n");
    printf("  Integer Overflow via EATT TX MTU in build_read_multi_rsp()\n");
    printf("  Vulnerable file: system/stack/gatt/gatt_sr.cc\n");
    printf("============================================================\n");

    test_overflow_arithmetic();
    test_mtu_rejection();
    test_legitimate_large_mtu();
    test_mtu_boundary();

    printf("\n============================================================\n");
    printf("  Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("============================================================\n\n");

    return tests_failed > 0 ? 1 : 0;
}
