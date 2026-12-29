/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef CEVA_SERVICE_H
#define CEVA_SERVICE_H

#include "ceva_bench.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CB_POLL_MS 50u
#define CB_FRAME_MS 500u
#define CB_WRITE_MS 500u

/* Transfer at most length bytes. Positive results count bytes transferred,
 * zero denotes a poll timeout, and negative values denote EOF or an error.
 * Each callback must honor timeout_ms and may not retain a buffer pointer. */
typedef struct {
    void *ctx;
    int (*read)(void *ctx, uint8_t *dst, size_t length, uint32_t timeout_ms);
    int (*write)(void *ctx, const uint8_t *src, size_t length, uint32_t timeout_ms);
} cb_stream;

enum { CB_SERVICE_OK = 0, CB_SERVICE_ABORTED = 1, CB_SERVICE_UNCERTAIN = 2 };

/* Serve one trusted connection through VERIFY, EOF or failure. Never reconnect.
 * The caller must close the stream and keep an uncertain fixture locked out. */
int cb_serve(const cb_hal *hal, const cb_stream *stream);

#ifdef __cplusplus
}
#endif
#endif
