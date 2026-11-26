/*
 * test_regression.c
 *
 * Regression test suite for build_read_multi_rsp() covering edge cases
 * for both CVE-2023-40129 (underflow) and CVE-2023-35673 (overflow).
 *
 * Tests the PATCHED version to verify it handles all boundary conditions
 * correctly, and spot-checks the vulnerable version's arithmetic where safe.
 */

#include "gatt_types.h"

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

/* Helper: fill attrs array with identical values */
static void fill_attrs(tGATT_VALUE *attrs, int count, uint16_t len) {
    for (int i = 0; i < count; i++) {
        attrs[i].handle = (uint16_t)(0x0001 + i);
        attrs[i].len = len;
        memset(attrs[i].value, 0x41 + (i % 26), len < GATT_MAX_ATTR_LEN ? len : GATT_MAX_ATTR_LEN);
    }
}

/* ------------------------------------------------------------------ */
/*  Normal operation — no overflow/underflow expected                  */
/* ------------------------------------------------------------------ */

static void test_single_attr_fixed(void) {
    printf("\n--- Normal: single attribute, fixed-length ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 20);

    harness_output_t out;
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, 100, false, &out);

    /* 1 opcode + 20 value = 21 */
    report("single attr fixed: status OK", out.status == HARNESS_OK);
    report("single attr fixed: len = 21", buf->len == 21);
    report("single attr fixed: total_written = 20", out.total_written == 20);
    free(buf);
}

static void test_single_attr_variable(void) {
    printf("\n--- Normal: single attribute, variable-length ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 20);

    harness_output_t out;
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, 100, true, &out);

    /* 1 opcode + (2 prefix + 20 value) = 23 */
    report("single attr var: status OK", out.status == HARNESS_OK);
    report("single attr var: len = 23", buf->len == 23);
    report("single attr var: total_written = 20", out.total_written == 20);
    free(buf);
}

static void test_multiple_attrs_fit(void) {
    printf("\n--- Normal: 3 attributes fit in MTU=100 ---\n");
    tGATT_VALUE attrs[3];
    fill_attrs(attrs, 3, 20);

    harness_output_t out;
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 3, 100, true, &out);

    /* 1 + 3*(2+20) = 1 + 66 = 67 */
    report("3 attrs fit: status OK", out.status == HARNESS_OK);
    report("3 attrs fit: len = 67", buf->len == 67);
    report("3 attrs fit: total_written = 60", out.total_written == 60);
    free(buf);
}

/* ------------------------------------------------------------------ */
/*  Boundary conditions around total_len vs mtu                       */
/* ------------------------------------------------------------------ */

static void test_exact_mtu_fit(void) {
    printf("\n--- Boundary: total_len == mtu exactly ---\n");
    /* 3 attrs × 16 bytes, variable_len, MTU=55: 1 + 3*(16+2) = 55 */
    tGATT_VALUE attrs[3];
    fill_attrs(attrs, 3, 16);

    harness_output_t out;
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 3, 55, true, &out);

    report("exact fit: status OK", out.status == HARNESS_OK);
    report("exact fit: len = 55", buf->len == 55);
    free(buf);
}

static void test_one_byte_over_mtu(void) {
    printf("\n--- Boundary: total_len == mtu + 1 (truncation) ---\n");
    /* 1 attr of len=53, variable_len, MTU=55: 1 + (2+53) = 56, overshoot = 1
     * Patched: truncates to len = 53 - 1 = 52 */
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 53);

    harness_output_t out;
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, 55, true, &out);

    report("1 over: status is TRUNCATED", out.status == HARNESS_TRUNCATED);
    report("1 over: computed_len = 52", out.computed_len == 52);
    /* 1 + 2 + 52 = 55 */
    report("1 over: buf len = 55", buf->len == 55);
    free(buf);
}

static void test_one_byte_under_mtu(void) {
    printf("\n--- Boundary: total_len == mtu - 1 (fits with room) ---\n");
    /* 1 attr of len=51, variable_len, MTU=55: 1 + (2+51) = 54 */
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 51);

    harness_output_t out;
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, 55, true, &out);

    report("1 under: status OK", out.status == HARNESS_OK);
    report("1 under: len = 54", buf->len == 54);
    free(buf);
}

/* ------------------------------------------------------------------ */
/*  Maximum attribute sizes                                           */
/* ------------------------------------------------------------------ */

static void test_max_attr_size(void) {
    printf("\n--- Max attr: GATT_MAX_ATTR_LEN (512) ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, GATT_MAX_ATTR_LEN);

    harness_output_t out;
    /* MTU=517 (GATT_MAX_MTU): 1 + (2+512) = 515, fits */
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, GATT_MAX_MTU, true, &out);

    report("max attr: status OK", out.status == HARNESS_OK);
    report("max attr: len = 515", buf->len == 515);
    report("max attr: total_written = 512", out.total_written == 512);
    free(buf);
}

static void test_max_attr_needs_truncation(void) {
    printf("\n--- Max attr: 512 bytes in small MTU (truncation) ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, GATT_MAX_ATTR_LEN);

    harness_output_t out;
    /* MTU=100, variable_len: 1 + (2+512) = 515, overshoot = 415
     * truncated len = 512 - 415 = 97 */
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, 100, true, &out);

    report("max attr trunc: status is TRUNCATED", out.status == HARNESS_TRUNCATED);
    report("max attr trunc: computed_len = 97", out.computed_len == 97);
    /* 1 + 2 + 97 = 100 */
    report("max attr trunc: buf len = 100", buf->len == 100);
    free(buf);
}

/* ------------------------------------------------------------------ */
/*  Various MTU values                                                */
/* ------------------------------------------------------------------ */

static void test_minimum_mtu(void) {
    printf("\n--- MTU: minimum BLE MTU (23) ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 20);

    harness_output_t out;
    /* variable_len: 1 + (2+20) = 23 = MTU, exact fit */
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, GATT_DEF_BLE_MTU_SIZE, true, &out);

    report("min MTU: status OK", out.status == HARNESS_OK);
    report("min MTU: len = 23", buf->len == 23);
    free(buf);
}

static void test_mtu_too_small_for_attr(void) {
    printf("\n--- MTU: too small for even one attribute header ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 20);

    harness_output_t out;
    /* MTU=3, variable_len: 1 + (2+20) = 23 >> 3, overshoot=20 >= attr_len=20 → stop */
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, 3, true, &out);

    report("tiny MTU: first attr doesn't fit → ERROR", out.status == HARNESS_ERROR);
    free(buf);
}

static void test_mtu_512(void) {
    printf("\n--- MTU: 512 with multiple large attributes ---\n");
    tGATT_VALUE attrs[5];
    fill_attrs(attrs, 5, 100);

    harness_output_t out;
    /* variable_len: 1 + 5*(2+100) = 1 + 510 = 511, fits in 512 */
    BT_HDR *buf = build_read_multi_rsp_patched(attrs, 5, 512, true, &out);

    report("MTU 512: status OK", out.status == HARNESS_OK);
    report("MTU 512: len = 511", buf->len == 511);
    report("MTU 512: total_written = 500", out.total_written == 500);
    free(buf);
}

/* ------------------------------------------------------------------ */
/*  variable_len true vs false                                        */
/* ------------------------------------------------------------------ */

static void test_fixed_vs_variable(void) {
    printf("\n--- Comparison: fixed-length vs variable-length ---\n");
    tGATT_VALUE attrs[2];
    fill_attrs(attrs, 2, 30);

    harness_output_t out_fixed, out_var;
    BT_HDR *buf_fixed = build_read_multi_rsp_patched(attrs, 2, 100, false, &out_fixed);
    BT_HDR *buf_var   = build_read_multi_rsp_patched(attrs, 2, 100, true,  &out_var);

    /* fixed: 1 + 2*30 = 61 */
    /* var:   1 + 2*(2+30) = 65 */
    report("fixed-len: buf len = 61", buf_fixed->len == 61);
    report("var-len: buf len = 65", buf_var->len == 65);
    report("var-len is 4 bytes larger (2 prefixes × 2 bytes)", buf_var->len == buf_fixed->len + 4);
    report("both status OK", out_fixed.status == HARNESS_OK && out_var.status == HARNESS_OK);

    free(buf_fixed);
    free(buf_var);
}

/* ------------------------------------------------------------------ */
/*  MTU rejection for CVE-2023-35673 (EATT attack values)             */
/* ------------------------------------------------------------------ */

static void test_eatt_mtu_rejection(void) {
    printf("\n--- EATT MTU: rejection of values > GATT_MAX_MTU ---\n");
    tGATT_VALUE attrs[1];
    fill_attrs(attrs, 1, 10);

    struct { uint16_t mtu; bool should_reject; } cases[] = {
        {23,     false},
        {517,    false},  /* GATT_MAX_MTU — valid */
        {518,    true},   /* 1 over */
        {1000,   true},
        {0x7FFF, true},
        {0xFFEB, true},   /* attacker's EATT value */
        {0xFFFF, true},
    };
    int n = sizeof(cases) / sizeof(cases[0]);

    for (int i = 0; i < n; i++) {
        harness_output_t out;
        BT_HDR *buf = build_read_multi_rsp_patched(attrs, 1, cases[i].mtu, true, &out);
        bool rejected = (out.status == HARNESS_MTU_REJECTED);

        char name[128];
        snprintf(name, sizeof(name), "EATT MTU 0x%04X (%5u): %s",
                 cases[i].mtu, cases[i].mtu,
                 cases[i].should_reject ? "rejected" : "accepted");
        report(name, rejected == cases[i].should_reject);
        free(buf);
    }
}

/* ------------------------------------------------------------------ */
/*  Underflow arithmetic verification (safe — no memcpy)              */
/* ------------------------------------------------------------------ */

static void test_underflow_arithmetic_cases(void) {
    printf("\n--- Underflow arithmetic: various trigger conditions ---\n");

    /* The underflow formula: len = attr_len - (total_len - mtu)
     * where total_len = buf_len + attr_len + (variable_len ? 2 : 0)
     * Underflow when: (total_len - mtu) > attr_len
     *   i.e. buf_len + (variable_len ? 2 : 0) > mtu
     *
     * With variable_len=true, underflow when buf_len + 2 > mtu,
     * i.e. buf_len >= mtu - 1.
     */
    struct {
        uint16_t buf_len;
        uint16_t attr_len;
        uint16_t mtu;
        bool variable_len;
        bool expect_underflow;
    } cases[] = {
        /* buf_len=55, attr_len=16, mtu=55, var=true → underflow */
        {55, 16, 55, true,  true},
        /* buf_len=54, attr_len=16, mtu=55, var=true → total=72, overshoot=17, 17>16 → underflow */
        {54, 16, 55, true,  true},
        /* buf_len=53, attr_len=16, mtu=55, var=true → total=71, overshoot=16, 16>=16 → edge (stops) */
        {53, 16, 55, true,  true},
        /* buf_len=52, attr_len=16, mtu=55, var=true → total=70, overshoot=15, 15<16 → truncation, no underflow */
        {52, 16, 55, true,  false},
        /* buf_len=55, attr_len=16, mtu=55, var=false → total=71, overshoot=16, 16>=16 → edge (stops) */
        {55, 16, 55, false, true},
        /* buf_len=50, attr_len=16, mtu=55, var=false → total=66, overshoot=11, 11<16 → no underflow */
        {50, 16, 55, false, false},
    };
    int n = sizeof(cases) / sizeof(cases[0]);

    for (int i = 0; i < n; i++) {
        uint16_t total = (uint16_t)(cases[i].buf_len + cases[i].attr_len);
        if (cases[i].variable_len) total += 2;

        bool would_underflow = false;
        if (total > cases[i].mtu) {
            uint16_t overshoot = total - cases[i].mtu;
            would_underflow = (overshoot >= cases[i].attr_len);
        }

        char name[256];
        snprintf(name, sizeof(name),
                 "buf=%u attr=%u mtu=%u var=%d → %s",
                 cases[i].buf_len, cases[i].attr_len, cases[i].mtu,
                 cases[i].variable_len,
                 cases[i].expect_underflow ? "underflow" : "safe");
        report(name, would_underflow == cases[i].expect_underflow);
    }
}

/* ------------------------------------------------------------------ */

int main(void) {
    printf("============================================================\n");
    printf("  Regression Test Suite\n");
    printf("  build_read_multi_rsp() — Boundary and Edge Cases\n");
    printf("============================================================\n");

    test_single_attr_fixed();
    test_single_attr_variable();
    test_multiple_attrs_fit();
    test_exact_mtu_fit();
    test_one_byte_over_mtu();
    test_one_byte_under_mtu();
    test_max_attr_size();
    test_max_attr_needs_truncation();
    test_minimum_mtu();
    test_mtu_too_small_for_attr();
    test_mtu_512();
    test_fixed_vs_variable();
    test_eatt_mtu_rejection();
    test_underflow_arithmetic_cases();

    printf("\n============================================================\n");
    printf("  Regression Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("============================================================\n\n");

    return tests_failed > 0 ? 1 : 0;
}
