/*
 * build_read_multi_rsp_patched.c
 *
 * Patched version of build_read_multi_rsp() incorporating fixes for:
 *   CVE-2023-40129 — use size_t for intermediate calculations, bounds check
 *   CVE-2023-35673 — use size_t instead of uint16_t, enforce max MTU
 *
 * Based on AOSP patches:
 *   8770c07c102c7fdc74626dc717acc8f6dd1c92cc (CVE-2023-35673)
 *   c0151aa3ba76c785b32c7f9d16c98febe53017b1 (CVE-2023-40129)
 *   d8d95291f16a8f18f8ffbd6322c14686897c5730 (EATT MTU cap)
 */

#include "gatt_types.h"

/* Maximum allowed EATT TX MTU — from the EATT fix */
#define EATT_MAX_TX_MTU  GATT_MAX_MTU  /* 517 */

/*
 * build_read_multi_rsp_patched()
 *
 * Same interface as the vulnerable version, but with:
 *   1. size_t for all intermediate arithmetic (CVE-2023-35673 fix)
 *   2. Proper bounds check before truncation (CVE-2023-40129 fix)
 *   3. MTU validation capping at EATT_MAX_TX_MTU (EATT fix)
 */
BT_HDR *build_read_multi_rsp_patched(
    const tGATT_VALUE attrs[],
    uint16_t num_attrs,
    uint16_t mtu,
    bool variable_len,
    harness_output_t *out)
{
    out->status = HARNESS_OK;
    out->computed_len = 0;
    out->total_written = 0;
    out->buffer_size = mtu;
    out->would_overflow = false;

    /*
     * FIX (CVE-2023-35673 / EATT MTU cap):
     * Reject or clamp MTU values that exceed the protocol maximum.
     * In the AOSP fix, this is enforced in eatt_impl.h when the EATT
     * connection is established.  We also validate here defensively.
     */
    if (mtu > EATT_MAX_TX_MTU) {
        out->status = HARNESS_MTU_REJECTED;
        out->computed_len = 0;
        /* Still allocate a minimal buffer for the caller to free */
        BT_HDR *p_buf = alloc_bt_hdr(GATT_DEF_BLE_MTU_SIZE);
        return p_buf;
    }

    BT_HDR *p_buf = alloc_bt_hdr((size_t)mtu);

    uint8_t *p = p_buf->data;
    *p++ = variable_len ? GATT_RSP_READ_MULTI_VAR : GATT_RSP_READ_MULTI;
    p_buf->len = 1;

    for (uint16_t i = 0; i < num_attrs; i++) {
        uint16_t attr_len = attrs[i].len;

        /*
         * FIX (CVE-2023-35673):
         * Use size_t for all intermediate size calculations to prevent
         * uint16_t overflow when accumulating lengths.
         */
        size_t total_len = (size_t)p_buf->len + (size_t)attr_len;
        if (variable_len) {
            total_len += 2;
        }

        /*
         * FIX (CVE-2023-40129):
         * Use size_t for `len` and perform a safe truncation that accounts
         * for the +2 length prefix.  Check that the result is non-negative
         * before proceeding.
         */
        size_t len = attr_len;
        bool is_truncated = false;

        if (total_len > (size_t)mtu) {
            size_t overshoot = total_len - (size_t)mtu;
            if (overshoot >= (size_t)attr_len) {
                /* Cannot fit even one byte of this attribute — stop here */
                if (i == 0) {
                    /* First attribute doesn't fit at all */
                    out->status = HARNESS_ERROR;
                }
                break;
            }
            len = (size_t)attr_len - overshoot;
            is_truncated = true;
        }

        /* Additional safety: verify we won't write past the buffer */
        size_t header_bytes = variable_len ? 2 : 0;
        size_t space_needed = header_bytes + len;
        size_t space_available = (size_t)mtu - (size_t)p_buf->len;

        if (space_needed > space_available) {
            /* Should not happen after the fix above, but defense in depth */
            out->status = HARNESS_BUFFER_OVERFLOW;
            break;
        }

        /* Write per-attribute length prefix */
        if (variable_len) {
            uint16_t len16 = (uint16_t)len;
            *p++ = (uint8_t)(len16 & 0xFF);
            *p++ = (uint8_t)((len16 >> 8) & 0xFF);
            p_buf->len += 2;
        }

        /* Safe memcpy — len is verified to fit */
        memcpy(p, attrs[i].value, len);
        p += len;
        p_buf->len += (uint16_t)len;
        out->total_written += len;
        out->computed_len = (uint16_t)len;

        if (is_truncated) {
            out->status = HARNESS_TRUNCATED;
            break;
        }
    }

    return p_buf;
}
