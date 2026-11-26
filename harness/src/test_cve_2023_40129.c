/*
 * test_cve_2023_40129.c
 *
 * Test driver for CVE-2023-40129: integer underflow in build_read_multi_rsp()
 * when variable_len is true.
 *
 * The scenario: MTU=55, 4 reads of 16-byte attributes with variable_len=true.
 *
 *   After 3 attributes: p_buf->len = 1 + 3*(16+2) = 55
 *   4th attribute:
 *     total_len = 55 + 16 + 2 = 73
 *     73 > 55 → truncation branch
 *     len = 16 - (73 - 55) = 16 - 18 = (uint16_t)(-2) = 0xFFFE
 *
 * The memcpy(p, value, 0xFFFE) causes a ~64KB heap overflow.
 *
 * Usage:
 *   Normal build:  shows the underflowed value, skips actual overflow
 *   ASan build:    triggers heap-buffer-overflow in the vulnerable version
 */

#include "gatt_types.h"

/* Declarations for vulnerable and patched functions */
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
 * Test 1: Demonstrate the integer underflow (vulnerable version).
 *
 * In a non-ASan build we call the vulnerable function but it will
 * crash or corrupt memory.  We use a flag to control whether we
 * actually perform the dangerous memcpy.
 */
static void test_underflow_detection(void) {
    printf("\n=== CVE-2023-40129: Integer Underflow Detection ===\n\n");

    /* Set up 4 attributes, each 16 bytes, filled with 0x41 */
    tGATT_VALUE attrs[4];
    for (int i = 0; i < 4; i++) {
        attrs[i].handle = (uint16_t)(0x0001 + i);
        attrs[i].len = 16;
        memset(attrs[i].value, 0x41, 16);
    }

    uint16_t mtu = 55;
    bool variable_len = true;

    /*
     * Reproduce the arithmetic manually to verify the underflow.
     * After 3 attributes: p_buf->len = 1 + 3*(16+2) = 55
     * 4th attribute:
     *   total_len = 55 + 16 + 2 = 73
     *   len = 16 - (73 - 55) = 16 - 18
     *   As uint16_t: 0x0010 - 0x0012 = 0xFFFE
     */
    uint16_t p_buf_len_after_3 = 1 + 3 * (16 + 2);  /* = 55 */
    uint16_t attr_len = 16;
    uint16_t total_len = (uint16_t)(p_buf_len_after_3 + attr_len + 2);  /* = 73 */
    uint16_t underflowed_len = attr_len - (total_len - mtu);  /* underflows */

    printf("  Arithmetic verification:\n");
    printf("    p_buf->len after 3 attrs : %u\n", p_buf_len_after_3);
    printf("    4th attr_len             : %u\n", attr_len);
    printf("    total_len (with +2)      : %u\n", total_len);
    printf("    overshoot (total - mtu)  : %u\n", (uint16_t)(total_len - mtu));
    printf("    len = %u - %u            : %u (0x%04X)\n",
           attr_len, (uint16_t)(total_len - mtu),
           underflowed_len, underflowed_len);
    printf("\n");

    report("uint16_t underflow produces 0xFFFE",
           underflowed_len == 0xFFFE);
    report("Underflowed len exceeds buffer size",
           underflowed_len > mtu);
    report("Underflowed len is ~64KB",
           underflowed_len > 60000);

#ifdef ENABLE_DANGEROUS_MEMCPY
    /*
     * Actually call the vulnerable function with the dangerous memcpy.
     * This WILL trigger a heap-buffer-overflow under ASan.
     * Without ASan, it's undefined behavior (likely SIGSEGV).
     */
    printf("\n  Calling vulnerable function (DANGEROUS — ASan will catch)...\n");
    harness_output_t vout;
    BT_HDR *vbuf = build_read_multi_rsp_vulnerable(attrs, 4, mtu, variable_len, &vout);
    printf("    Vulnerable computed_len: %u (0x%04X)\n", vout.computed_len, vout.computed_len);
    printf("    Status: %d\n", vout.status);
    report("Vulnerable function detects underflow",
           vout.status == HARNESS_UNDERFLOW_DETECTED);
    report("Computed len matches expected 0xFFFE",
           vout.computed_len == 0xFFFE);
    free(vbuf);
#else
    printf("\n  Skipping dangerous memcpy (build with ENABLE_DANGEROUS_MEMCPY to test).\n");
    printf("  Use 'make test-asan' to see ASan catch the heap-buffer-overflow.\n");
#endif
}

/*
 * Test 2: Verify the patched version handles this correctly.
 */
static void test_patched_behavior(void) {
    printf("\n=== CVE-2023-40129: Patched Behavior ===\n\n");

    tGATT_VALUE attrs[4];
    for (int i = 0; i < 4; i++) {
        attrs[i].handle = (uint16_t)(0x0001 + i);
        attrs[i].len = 16;
        memset(attrs[i].value, 0x41, 16);
    }

    uint16_t mtu = 55;
    bool variable_len = true;

    harness_output_t pout;
    BT_HDR *pbuf = build_read_multi_rsp_patched(attrs, 4, mtu, variable_len, &pout);

    printf("  Patched function results:\n");
    printf("    Status       : %d\n", pout.status);
    printf("    Computed len : %u\n", pout.computed_len);
    printf("    Total written: %zu\n", pout.total_written);
    printf("    Buffer size  : %zu\n", pout.buffer_size);
    printf("    Would overflow: %s\n", pout.would_overflow ? "YES" : "NO");
    printf("\n");

    /* The patched version should NOT underflow — it should either
     * truncate properly or stop before the 4th attribute. */
    report("Patched len does not underflow",
           pout.computed_len < GATT_MAX_ATTR_LEN);
    report("Patched total written fits in buffer",
           pout.total_written <= (size_t)mtu);
    report("Patched status is not underflow",
           pout.status != HARNESS_UNDERFLOW_DETECTED);
    report("Patched status is not buffer overflow",
           pout.status != HARNESS_BUFFER_OVERFLOW);
    report("No dangerous overflow flag",
           !pout.would_overflow);

    free(pbuf);
}

/*
 * Test 3: Verify normal operation (3 attrs fit fine).
 */
static void test_normal_operation(void) {
    printf("\n=== CVE-2023-40129: Normal Operation (3 attrs fit) ===\n\n");

    tGATT_VALUE attrs[3];
    for (int i = 0; i < 3; i++) {
        attrs[i].handle = (uint16_t)(0x0001 + i);
        attrs[i].len = 16;
        memset(attrs[i].value, 0x42, 16);
    }

    uint16_t mtu = 55;

    harness_output_t pout;
    BT_HDR *pbuf = build_read_multi_rsp_patched(attrs, 3, mtu, true, &pout);

    /* 1 + 3*(16+2) = 55 = exactly MTU, should fit */
    printf("  3 attrs with MTU=55, variable_len=true:\n");
    printf("    Expected p_buf->len: 55\n");
    printf("    Actual p_buf->len  : %u\n", pbuf->len);
    printf("    Status             : %d\n", pout.status);
    printf("\n");

    report("3 attributes fit exactly in MTU",
           pbuf->len == 55);
    report("Status is OK",
           pout.status == HARNESS_OK);

    free(pbuf);
}

int main(void) {
    printf("============================================================\n");
    printf("  CVE-2023-40129 Test Suite\n");
    printf("  Integer Underflow in build_read_multi_rsp()\n");
    printf("  Vulnerable file: system/stack/gatt/gatt_sr.cc\n");
    printf("============================================================\n");

    test_underflow_detection();
    test_patched_behavior();
    test_normal_operation();

    printf("\n============================================================\n");
    printf("  Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("============================================================\n\n");

    return tests_failed > 0 ? 1 : 0;
}
