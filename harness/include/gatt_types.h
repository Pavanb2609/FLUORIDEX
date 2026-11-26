/*
 * gatt_types.h — Minimal type definitions mirroring AOSP Fluoride Bluetooth
 * stack types used in build_read_multi_rsp().
 *
 * These are simplified reproductions for isolated vulnerability research.
 * They capture the essential structure and arithmetic that leads to
 * CVE-2023-40129 (integer underflow) and CVE-2023-35673 (integer overflow).
 */

#ifndef GATT_TYPES_H
#define GATT_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* AOSP constants */
#define GATT_MAX_ATTR_LEN       512
#define GATT_MAX_MTU            517
#define GATT_DEF_BLE_MTU_SIZE   23
#define GATT_MAX_READ_MULTI_HANDLES 10

/* ATT opcodes */
#define GATT_RSP_READ_MULTI     0x0F
#define GATT_RSP_READ_MULTI_VAR 0x21

/* BT_HDR — simplified Bluetooth buffer header.
 * In AOSP, this is defined in bt_target.h.
 * The key field is `len` which tracks how many bytes of payload are used. */
typedef struct {
    uint16_t len;        /* payload length currently used */
    uint16_t offset;     /* offset from start of data to payload */
    uint16_t layer_specific;
    uint8_t  data[];     /* flexible array: the actual buffer */
} BT_HDR;

/* tGATT_VALUE — holds one attribute value read from the GATT database.
 * In AOSP this is in gatt_api.h. */
typedef struct {
    uint16_t handle;
    uint16_t len;                        /* length of this attribute value */
    uint8_t  value[GATT_MAX_ATTR_LEN];   /* the attribute data */
} tGATT_VALUE;

/* tGATT_READ_MULTI — the parsed Read Multiple request.
 * variable_len distinguishes Read Multiple (0x0E) from
 * Read Multiple Variable Length (0x20). */
typedef struct {
    uint16_t num_handles;
    uint16_t handles[GATT_MAX_READ_MULTI_HANDLES];
    bool     variable_len;   /* true = variable-length response (opcode 0x20) */
} tGATT_READ_MULTI;

/* tGATT_SR_CMD — server command context, simplified. */
typedef struct {
    tGATT_READ_MULTI multi_req;
} tGATT_SR_CMD;

/* Result codes for our harness functions */
typedef enum {
    HARNESS_OK = 0,
    HARNESS_UNDERFLOW_DETECTED,
    HARNESS_OVERFLOW_DETECTED,
    HARNESS_MTU_REJECTED,
    HARNESS_BUFFER_OVERFLOW,
    HARNESS_TRUNCATED,
    HARNESS_ERROR
} harness_result_t;

/* Result structure returned by harness functions */
typedef struct {
    harness_result_t status;
    uint16_t         computed_len;    /* the `len` value computed for memcpy */
    size_t           total_written;   /* bytes actually written to buffer */
    size_t           buffer_size;     /* allocated size of output buffer */
    bool             would_overflow;  /* did len exceed remaining buffer? */
} harness_output_t;

/*
 * Allocate a BT_HDR with `buf_size` bytes of data space.
 * Caller must free() the returned pointer.
 */
static inline BT_HDR *alloc_bt_hdr(size_t buf_size) {
    BT_HDR *p = (BT_HDR *)calloc(1, sizeof(BT_HDR) + buf_size);
    if (!p) {
        fprintf(stderr, "alloc_bt_hdr: out of memory\n");
        exit(1);
    }
    p->len = 0;
    p->offset = 0;
    return p;
}

#endif /* GATT_TYPES_H */
