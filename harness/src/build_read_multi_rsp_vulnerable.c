/*
 * build_read_multi_rsp_vulnerable.c
 *
 * Standalone reproduction of the VULNERABLE logic from
 * build_read_multi_rsp() in system/stack/gatt/gatt_sr.cc.
 *
 * Contains BOTH bugs:
 *   CVE-2023-40129 — integer underflow in variable-length truncation
 *   CVE-2023-35673 — integer overflow via large EATT TX MTU
 *
 * This code is for isolated security research only.
 */

#include "gatt_types.h"

/*
 * build_read_multi_rsp_vulnerable()
 *
 * Reproduces the vulnerable AOSP logic that assembles a GATT Read Multiple
 * (Variable Length) response from an array of attribute values.
 *
 * Parameters:
 *   attrs[]      — array of attribute values (synthetic inputs)
 *   num_attrs    — number of attributes
 *   mtu          — the negotiated MTU (uint16_t, can be attacker-controlled via EATT)
 *   variable_len — true for Read Multiple Variable Length (opcode 0x20)
 *   out          — output structure recording what happened
 *
 * Returns: pointer to the allocated BT_HDR response buffer (caller frees),
 *          or NULL on allocation failure.
 *
 * The buffer is allocated to exactly `mtu` bytes of data space.
 * Under normal operation the response fits within MTU.
 * Under CVE-2023-40129, `len` underflows to ~64KB and memcpy overruns the buffer.
 * Under CVE-2023-35673, uint16_t size tracking overflows with large MTU values.
 */
BT_HDR *build_read_multi_rsp_vulnerable(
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

    /* Allocate response buffer sized to MTU — matches AOSP behavior */
    BT_HDR *p_buf = alloc_bt_hdr((size_t)mtu);

    /* Write the response opcode as the first byte */
    uint8_t *p = p_buf->data;
    *p++ = variable_len ? GATT_RSP_READ_MULTI_VAR : GATT_RSP_READ_MULTI;
    p_buf->len = 1;

    /*
     * Process each attribute value and append it to the response buffer.
     *
     * BUG (CVE-2023-40129):
     *   When variable_len is true, total_len includes +2 for the length prefix,
     *   but the truncation formula subtracts (total_len - mtu) from attr_len
     *   WITHOUT accounting for the +2.  When the overshoot exceeds attr_len,
     *   the uint16_t subtraction wraps to a huge value.
     *
     * BUG (CVE-2023-35673):
     *   All size tracking uses uint16_t.  When mtu is a large attacker-controlled
     *   value (e.g. 0xFFEB via EATT), adding the fixed +2 length prefix to
     *   total_len causes uint16_t overflow, bypassing the (total_len > mtu) guard.
     */
    for (uint16_t i = 0; i < num_attrs; i++) {
        /* --- VULNERABLE: uint16_t arithmetic throughout --- */
        uint16_t attr_len = attrs[i].len;
        uint16_t len = attr_len;         /* will be used for memcpy */
        bool is_overflow = false;

        /*
         * total_len = current buffer usage + this attribute's value length
         * CVE-2023-35673: this addition can overflow uint16_t when mtu is large
         */
        uint16_t total_len = (uint16_t)(p_buf->len + attr_len);

        if (variable_len) {
            /* +2 bytes for the per-attribute length prefix */
            total_len += 2;   /* CVE-2023-35673: can overflow uint16_t here */
        }

        if (total_len > mtu) {
            /*
             * CVE-2023-40129: THE UNDERFLOW
             *
             * We want to truncate len so the response fits in MTU.
             * But (total_len - mtu) can exceed attr_len because total_len
             * includes the +2 that attr_len does not.
             *
             *   Example: mtu=55, p_buf->len=55, attr_len=16, variable_len=true
             *     total_len = 55 + 16 + 2 = 73
             *     73 > 55 → true
             *     len = 16 - (73 - 55) = 16 - 18 = (uint16_t)(-2) = 0xFFFE
             */
            len = attr_len - (total_len - mtu);  /* BUG: underflows */
            is_overflow = true;
        }

        out->computed_len = len;

#ifdef ENABLE_DANGEROUS_MEMCPY
        /*
         * Dangerous mode: faithfully reproduce the real AOSP behavior.
         * Skip the safety guard so the out-of-bounds memcpy below actually
         * executes and AddressSanitizer can report the heap overflow.
         */
        if ((size_t)len > (size_t)mtu) {
            out->would_overflow = true;
        }
#else
        /* Detect if the computed len would overflow the buffer */
        size_t remaining = (size_t)mtu - (size_t)p_buf->len;
        if (variable_len) {
            if (remaining < 2) {
                out->would_overflow = true;
                break;
            }
            remaining -= 2;
        }

        if ((size_t)len > remaining) {
            out->would_overflow = true;
            /* In the real AOSP code there is NO such check — the memcpy
             * proceeds with the underflowed len.  Safe mode records it and
             * stops before copying. */
            break;
        }
#endif

        /* Write the per-attribute length prefix (variable-length mode) */
        if (variable_len) {
            *p++ = (uint8_t)(len & 0xFF);
            *p++ = (uint8_t)((len >> 8) & 0xFF);
            p_buf->len += 2;
        }

        /*
         * THE DANGEROUS MEMCPY
         *
         * When len has underflowed to 0xFFFE, this copies ~64KB from
         * attrs[i].value (which is only GATT_MAX_ATTR_LEN=512 bytes)
         * into p_buf->data (which is only `mtu` bytes).
         *
         * Under ASan this will be caught as a heap-buffer-overflow.
         */
        memcpy(p, attrs[i].value, len);
        p += len;
        p_buf->len += len;
        out->total_written += len;

        if (is_overflow) {
            out->status = HARNESS_UNDERFLOW_DETECTED;
            break;  /* stop after demonstrating the bug */
        }
    }

    return p_buf;
}
