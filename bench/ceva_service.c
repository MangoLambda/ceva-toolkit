/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "ceva_service.h"

static uint32_t elapsed(const cb_hal *hal, uint32_t start)
{
    return (uint32_t)(hal->clock_ms(hal->ctx) - start);
}

/* Transfer exactly one frame. Deadline starts on the first byte for input,
 * or before the first write for output. The controller also enforces the idle
 * lease. A second limit on empty polls handles an unresponsive clock. */
static int transfer(const cb_stream *s, const cb_hal *hal, cb_controller *c,
                    uint8_t *data, size_t length, int writing)
{
    size_t offset = 0;
    uint32_t budget = writing ? CB_WRITE_MS : CB_IDLE_MS;
    uint32_t start = hal->clock_ms(hal->ctx);
    unsigned empty = 0;
    while (offset < length) {
        uint32_t age = elapsed(hal, start);
        uint32_t timeout, before;
        size_t remaining = length - offset;
        int n;
        if (age >= budget)
            return 0;
        timeout = budget - age < CB_POLL_MS ? budget - age : CB_POLL_MS;
        before = hal->clock_ms(hal->ctx);
        n = writing ? s->write(s->ctx, data + offset, remaining, timeout)
                    : s->read(s->ctx, data + offset, remaining, timeout);
        if (n < 0 || (size_t)n > remaining || elapsed(hal, before) > timeout ||
            elapsed(hal, start) > budget)
            return 0;
        if (!writing && !offset && n) {
            start = before;
            budget = CB_FRAME_MS;
            empty = 0;
        }
        if (!n && ++empty > budget / CB_POLL_MS + 1u)
            return 0;
        offset += (size_t)n;
        if (offset < length && c && cb_tick(c))
            return 0;
    }
    return 1;
}

int cb_serve(const cb_hal *hal, const cb_stream *stream)
{
    cb_controller controller;
    uint8_t request[CB_REQUEST_BYTES], reply[CB_REPLY_BYTES];
    unsigned frames;
    int attempted = 0, rejected = 0;
    int outcome = CB_SERVICE_ABORTED;
    if (!stream || !stream->read || !stream->write || cb_init(&controller, hal))
        return CB_SERVICE_ABORTED;
    /* At most 60 cases, five lifecycle messages and one rejected request.
     * A recovered controller may still owe its three cleanup receipts. */
    for (frames = 0; frames < CB_CASE_COUNT + 6u; ++frames) {
        size_t size;
        if (!transfer(stream, hal, &controller, request, sizeof request, 0))
            break;
        size = cb_exchange(&controller, request, sizeof request, reply, sizeof reply);
        /* Error replies follow synchronous recovery. Finish transmitting
         * their status even when the controller has latched uncertainty. */
        if (!size || !transfer(stream, hal, reply[22] ? NULL : &controller, reply, size, 1))
            break;
        if (request[20] == CB_ACQUIRE)
            attempted = 1;
        if (reply[22]) {
            if (reply[22] != 1 || !attempted || rejected)
                break;
            rejected = 1;
        } else if (request[20] == CB_VERIFY) {
            if (!rejected)
                outcome = CB_SERVICE_OK;
            break;
        }
    }
    if (cb_disconnect(&controller))
        return CB_SERVICE_UNCERTAIN;
    return outcome;
}
