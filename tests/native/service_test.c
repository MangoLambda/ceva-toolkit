/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* In-memory stream tests. This mock cannot start a program. */
#include "ceva_service.h"
#include <stdio.h>
#include <string.h>

enum fault {
    NONE, IDLE, PARTIAL, FROZEN_CLOCK, READ_LATE, READ_OVERSIZE, WRITE_ERROR,
    WRITE_STALL, WATCHDOG, TRANSMIT, DMA, STOP_FAILED, RELEASE_FAILED, VERIFY_FAILED
};

typedef struct {
    uint8_t requests[7 * CB_REQUEST_BYTES], replies[512];
    size_t size, consumed, sent;
    unsigned actions, polls, starts, phase;
    uint32_t clock;
    enum fault fault;
} mock;

static void append(mock *m, uint8_t op)
{
    uint8_t *q = m->requests + m->size;
    size_t i;
    uint32_t crc = UINT32_C(0xffffffff);
    memcpy(q, "CBQ1", 4);
    memset(q + 4, 0x51, 16);
    q[20] = op;
    q[21] = (uint8_t)(op == CB_CASE ? 0 : 255);
    memset(q + 22, op == CB_CASE ? 0x42 : 0, 64);
    for (i = 0; i < 86; ++i) {
        unsigned bit;
        crc ^= q[i];
        for (bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1u) ? UINT32_C(0xedb88320) : 0u);
    }
    for (i = 0; i < 4; ++i)
        q[86+i] = (uint8_t)((~crc) >> (8*i));
    m->size += CB_REQUEST_BYTES;
}

static void init(mock *m, enum fault fault)
{
    memset(m, 0, sizeof *m);
    m->clock = UINT32_MAX - 30u;  /* Exercise timer wrap. */
    m->fault = fault;
    append(m, CB_INSPECT);
    append(m, CB_ACQUIRE);
}

static void finish(mock *m)
{
    append(m, CB_STOP);
    append(m, CB_RELEASE);
    append(m, CB_VERIFY);
}

static uint32_t milliseconds(void *ctx)
{
    return ((mock *)ctx)->clock;
}

static int status(void *ctx, uint32_t *flags, uint32_t timeout)
{
    mock *m = (mock *)ctx;
    uint32_t bits = CB_VOLATILE | CB_WATCHDOG | CB_TX_DISABLED | CB_DMA_IDLE;
    if (m->phase == CB_ACQUIRE || m->phase == CB_STOP) {
        bits |= CB_EXCLUSIVE | CB_VECTORS;
        if (m->phase == CB_STOP)
            bits |= CB_HALTED;
        else if (m->polls) {
            if (m->fault == WATCHDOG)
                bits &= ~(uint32_t)CB_WATCHDOG;
            if (m->fault == TRANSMIT)
                bits &= ~(uint32_t)CB_TX_DISABLED;
            if (m->fault == DMA)
                bits &= ~(uint32_t)CB_DMA_IDLE;
        }
    } else {
        bits |= CB_STOCK | CB_IDLE | CB_AVAILABLE;
    }
    *flags = bits;
    return timeout == CB_TIMEOUT_MS ? 0 : -1;
}

static int action(void *ctx, uint8_t op, uint32_t timeout)
{
    mock *m = (mock *)ctx;
    m->phase = op;
    m->actions = 10*m->actions + op;
    if (timeout != CB_TIMEOUT_MS || (op == CB_STOP && m->fault == STOP_FAILED) ||
        (op == CB_RELEASE && m->fault == RELEASE_FAILED) ||
        (op == CB_VERIFY && m->fault == VERIFY_FAILED))
        return -1;
    return 0;
}

static int start(void *ctx, uint8_t slot, const uint8_t *digest,
                 const uint8_t *in, uint16_t n, const uint8_t *out, uint16_t len,
                 uint32_t timeout)
{
    (void)slot; (void)digest; (void)in; (void)n; (void)out; (void)len; (void)timeout;
    ++((mock *)ctx)->starts;
    return -1;
}

static int wait_for_slot(void *ctx, uint32_t timeout)
{
    (void)ctx; (void)timeout;
    return -1;
}

static int readback(void *ctx, uint8_t *in, uint16_t n, uint8_t *out,
                    uint16_t len, uint32_t timeout)
{
    (void)ctx; (void)in; (void)n; (void)out; (void)len; (void)timeout;
    return -1;
}

static int receive(void *ctx, uint8_t *dst, size_t n, uint32_t timeout)
{
    mock *m = (mock *)ctx;
    size_t count = n < 7 ? n : 7;
    if (!timeout || timeout > CB_POLL_MS)
        return -1;
    if (m->phase == CB_ACQUIRE) {
        ++m->polls;
        if (m->fault == READ_LATE)
            m->clock += timeout;
        if (m->fault == READ_OVERSIZE)
            return (int)n + 1;
        if (m->fault == FROZEN_CLOCK)
            return 0;
        if (m->fault == IDLE || (m->fault == PARTIAL && m->polls > 1)) {
            m->clock += timeout;
            return 0;
        }
    }
    if (count > m->size - m->consumed)
        count = m->size - m->consumed;
    if (!count)
        return -1;
    memcpy(dst, m->requests + m->consumed, count);
    m->consumed += count;
    ++m->clock;
    return (int)count;
}

static int send_bytes(void *ctx, const uint8_t *src, size_t n, uint32_t timeout)
{
    mock *m = (mock *)ctx;
    size_t count = n < 3 ? n : 3;
    if (!timeout || timeout > CB_POLL_MS || m->sent + count > sizeof m->replies)
        return -1;
    if (m->phase == CB_ACQUIRE) {
        if (m->fault == WRITE_ERROR)
            return -1;
        if (m->fault == WRITE_STALL) {
            m->clock += timeout;
            return 0;
        }
    }
    memcpy(m->replies + m->sent, src, count);
    m->sent += count;
    ++m->clock;
    return (int)count;
}

static int serve(mock *m)
{
    cb_hal h;
    cb_stream s;
    memset(&h, 0, sizeof h);
    h.ctx = m;
    h.origin = CB_MOCK;
    memset(h.build_id, 0x4d, sizeof h.build_id);
    h.clock_ms = milliseconds;
    h.status = status;
    h.action = action;
    h.start = start;
    h.wait = wait_for_slot;
    h.readback = readback;
    s.ctx = m;
    s.read = receive;
    s.write = send_bytes;
    return cb_serve(&h, &s);
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "service check failed at line %d: %s\n", __LINE__, #expr); \
    return 1; \
} } while (0)

int main(void)
{
    static const enum fault failures[] = {
        IDLE, PARTIAL, FROZEN_CLOCK, READ_LATE, READ_OVERSIZE,
        WRITE_ERROR, WRITE_STALL, WATCHDOG, TRANSMIT, DMA
    };
    static const enum fault uncertain[] = {STOP_FAILED, RELEASE_FAILED, VERIFY_FAILED};
    size_t i;
    mock m;
    init(&m, NONE);
    finish(&m);
    append(&m, CB_INSPECT);
    CHECK(serve(&m) == CB_SERVICE_OK);
    CHECK(m.actions == 2456 && m.consumed == 5 * CB_REQUEST_BYTES);
    CHECK(m.sent == 94 + 4*30 && !memcmp(m.replies, "CBR1", 4));
    CHECK(m.replies[m.sent-10] == CB_VERIFY && m.replies[m.sent-8] == 0);

    init(&m, NONE);
    CHECK(serve(&m) == CB_SERVICE_ABORTED && m.actions == 2456);  /* EOF */
    init(&m, NONE);
    append(&m, CB_CASE);
    m.size -= 1;
    CHECK(serve(&m) == CB_SERVICE_ABORTED && m.actions == 2456 && !m.starts);
    for (i = 0; i < sizeof failures / sizeof failures[0]; ++i) {
        init(&m, failures[i]);
        finish(&m);
        CHECK(serve(&m) == CB_SERVICE_ABORTED && m.actions == 2456);
        CHECK(m.consumed < 3 * CB_REQUEST_BYTES && !m.starts);
    }
    init(&m, NONE);
    append(&m, CB_CASE);
    finish(&m);
    CHECK(serve(&m) == CB_SERVICE_ABORTED);
    CHECK(m.starts == 1 && m.actions == 2456 && m.sent == 94 + 5*30);
    CHECK(m.replies[94+30+22] == 1 && m.replies[m.sent-8] == 0);
    for (i = 0; i < sizeof uncertain / sizeof uncertain[0]; ++i) {
        init(&m, uncertain[i]);
        finish(&m);
        CHECK(serve(&m) == CB_SERVICE_UNCERTAIN && m.actions == 2456);
        CHECK(m.replies[m.sent-8] == 2);
    }
    puts("Resident controller stream tests passed");
    return 0;
}
