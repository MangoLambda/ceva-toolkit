/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef CEVA_BENCH_H
#define CEVA_BENCH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CB_REQUEST_BYTES 90u
#define CB_REPLY_BYTES 1054u
#define CB_TIMEOUT_MS 200u
#define CB_IDLE_MS 10000u
#define CB_CASE_COUNT 60u

enum { CB_MOCK = 0, CB_HARDWARE = 1 };
enum {
    CB_INSPECT = 1, CB_ACQUIRE = 2, CB_CASE = 3,
    CB_STOP = 4, CB_RELEASE = 5, CB_VERIFY = 6
};
enum {
    CB_VOLATILE = 1u << 0, CB_WATCHDOG = 1u << 1, CB_TX_DISABLED = 1u << 2,
    CB_DMA_IDLE = 1u << 3, CB_STOCK = 1u << 4, CB_IDLE = 1u << 5,
    CB_AVAILABLE = 1u << 6, CB_EXCLUSIVE = 1u << 7, CB_VECTORS = 1u << 8,
    CB_HALTED = 1u << 9
};

/* Generated immutable inputs. Lengths include both guards and the token row. */
typedef struct {
    uint8_t digest[32];
    uint16_t input_bytes;
    uint16_t output_bytes;
    uint8_t inputs[448];
} cb_case;

/* Trusted fixture interface. Except for the monotonic clock, every callback
 * returns zero on success and must complete within its supplied timeout in ms.
 * An independent hardware watchdog must recover even if this process dies.
 * No callback may retain a buffer pointer, change persistent state or enable TX.
 * Configure origin and build_id from the installed provider, never from a client.
 * The build_id consisting of 32 bytes of 0x4d is reserved for CB_MOCK.
 */
typedef struct {
    void *ctx;
    uint8_t origin;
    uint8_t build_id[32];
    uint32_t (*clock_ms)(void *ctx);
    int (*status)(void *ctx, uint32_t *flags, uint32_t timeout_ms);
    /* ACQUIRE claims an exclusive lease. STOP, RELEASE and VERIFY must remain
     * safe after a failed acquisition or an earlier recovery step failing.
     * RELEASE also disposes of scratch. VERIFY independently checks stock idle. */
    int (*action)(void *ctx, uint8_t op, uint32_t timeout_ms);
    /* Refuse to start unless the resident self-test at zero-based slot has
     * independently matched digest, the watchdog is armed, and all interlocks
     * hold. Copy the two complete guarded buffers into isolated scratch.
     * Never accept code, caller-supplied addresses or nonresident programs. */
    int (*start)(void *ctx, uint8_t slot, const uint8_t *digest,
                 const uint8_t *inputs, uint16_t input_bytes,
                 const uint8_t *outputs, uint16_t output_bytes, uint32_t timeout_ms);
    int (*wait)(void *ctx, uint32_t timeout_ms);
    /* Fill both arrays from fresh readback, including guards and completion. */
    int (*readback)(void *ctx, uint8_t *inputs, uint16_t input_bytes,
                    uint8_t *outputs, uint16_t output_bytes, uint32_t timeout_ms);
} cb_hal;

/* Caller-owned, single-session storage. Fields are private to the controller. */
typedef struct {
    cb_hal hal;
    uint8_t session[16];
    uint8_t tokens[CB_CASE_COUNT][64];
    uint32_t last_ms;
    uint8_t next, pending, sequence, uncertain;
} cb_controller;

/* One instance per connection. Never reinitialize an active or uncertain lease.
 * Serialize calls on one thread. No callback may reenter the controller. */
int cb_init(cb_controller *c, const cb_hal *hal);
/* Supply space for CB_REPLY_BYTES. A zero return means close the transport.
 * Otherwise send exactly the returned byte count, including the trailing CRC. */
size_t cb_exchange(cb_controller *c, const uint8_t *request, size_t request_bytes,
                   uint8_t *reply, size_t capacity);
/* Poll at least every 100 ms between frames, including during partial reads.
 * Nonzero signals expiry or failure. Close via cb_disconnect on transport loss. */
int cb_tick(cb_controller *c);
/* Call on any transport error or end of stream. A nonzero result indicates
 * unconfirmed recovery. Isolate the fixture until independently checked. */
int cb_disconnect(cb_controller *c);

#ifdef __cplusplus
}
#endif
#endif
