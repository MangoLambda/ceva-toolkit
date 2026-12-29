/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "ceva_bench.h"
#include "ceva_cases.h"

#include <string.h>

#define CB_ROW 64u
#define CB_BASE (CB_VOLATILE | CB_WATCHDOG | CB_TX_DISABLED | CB_DMA_IDLE)
#define CB_HOME (CB_STOCK | CB_IDLE | CB_AVAILABLE)
#define CB_OWNED (CB_EXCLUSIVE | CB_VECTORS)

typedef char cb_check_count[(sizeof cb_cases / sizeof cb_cases[0] == CB_CASE_COUNT) ? 1 : -1];

/* This framing checksum detects transmission errors. The fixture and its
 * transport must establish trust independently of the checksum. */
static uint32_t crc32_ieee(const uint8_t *bytes, size_t n)
{
    uint32_t value = UINT32_C(0xffffffff);
    while (n--) {
        unsigned bit;
        value ^= *bytes++;
        for (bit = 0; bit < 8; ++bit)
            value = (value >> 1) ^ ((value & 1u) ? UINT32_C(0xedb88320) : 0u);
    }
    return ~value;
}

static uint32_t word(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int filled(const uint8_t *p, size_t len, uint8_t byte)
{
    while (len--)
        if (*p++ != byte)
            return 0;
    return 1;
}

static uint32_t now(const cb_controller *c)
{
    return c->hal.clock_ms(c->hal.ctx);
}

static int overdue(const cb_controller *c, uint32_t started)
{
    /* Unsigned elapsed time also handles the millisecond clock wrapping. */
    return (uint32_t)(now(c) - started) > CB_TIMEOUT_MS;
}

static int status_ok(cb_controller *c, uint32_t need, uint32_t forbid)
{
    uint32_t flags = 0;
    uint32_t start = now(c);
    need |= CB_BASE;
    return !c->hal.status(c->hal.ctx, &flags, CB_TIMEOUT_MS) && !overdue(c, start) &&
           (flags & need) == need && !(flags & forbid);
}

static int action_ok(cb_controller *c, uint8_t op)
{
    uint32_t start = now(c);
    return !c->hal.action(c->hal.ctx, op, CB_TIMEOUT_MS) && !overdue(c, start);
}

/* pending identifies the next *physical* cleanup step. Always advance, even
 * after an error, so release and independent verification are still attempted.
 * A later successful step cannot clear an earlier ambiguous result. */
static void cleanup_step(cb_controller *c)
{
    uint8_t op = c->pending;
    int performed = action_ok(c, op);
    int confirmed;
    if (op == CB_STOP)
        confirmed = status_ok(c, CB_EXCLUSIVE | CB_HALTED, CB_STOCK);
    else
        confirmed = status_ok(c, CB_HOME, CB_EXCLUSIVE);
    if (!performed || !confirmed)
        c->uncertain = 1;
    c->pending = op == CB_VERIFY ? 0 : (uint8_t)(op + 1u);
}

static void recover(cb_controller *c)
{
    /* After an automatic recovery, allow the host's ordered cleanup requests
     * to obtain receipts for the already completed steps. Never run twice. */
    c->next = c->pending;
    while (c->pending)
        cleanup_step(c);
    if (c->uncertain)
        c->next = 0;
}

int cb_init(cb_controller *c, const cb_hal *hal)
{
    size_t i;
    if (!c)
        return -1;
    memset(c, 0, sizeof *c);
    if (!hal || hal->origin > CB_HARDWARE || filled(hal->build_id, 32, 0) ||
        ((hal->origin == CB_MOCK) != filled(hal->build_id, 32, 0x4d)) ||
        !hal->clock_ms || !hal->status || !hal->action || !hal->start ||
        !hal->wait || !hal->readback || filled(cb_suite, 32, 0))
        return -1;
    for (i = 0; i < CB_CASE_COUNT; ++i) {
        const cb_case *item = &cb_cases[i];
        if (item->output_bytes < 256 || item->output_bytes > 448 ||
            item->output_bytes % CB_ROW || item->input_bytes != item->output_bytes + 128u ||
            !filled(item->inputs, CB_ROW, 0xa5) || filled(item->digest, 32, 0))
            return -1;
    }
    c->hal = *hal;
    c->next = CB_INSPECT;
    c->last_ms = now(c);
    return 0;
}

int cb_disconnect(cb_controller *c)
{
    if (!c || !c->hal.clock_ms)
        return -1;
    recover(c);
    c->next = 0;
    memset(c->session, 0, sizeof c->session);
    memset(c->tokens, 0, sizeof c->tokens);
    return c->uncertain ? -1 : 0;
}

static int expired(cb_controller *c)
{
    if (!c || !c->hal.clock_ms || c->uncertain)
        return 1;
    if (c->next && (uint32_t)(now(c) - c->last_ms) >= CB_IDLE_MS) {
        (void)cb_disconnect(c);
        return 1;
    }
    return 0;
}

int cb_tick(cb_controller *c)
{
    if (expired(c))
        return -1;
    /* While waiting for the next frame, loss of an interlock requires
     * the same immediate recovery as a failed foreground operation. */
    if ((c->pending == CB_STOP && !status_ok(c, CB_OWNED, CB_STOCK)) ||
        (c->pending == CB_RELEASE && !status_ok(c, CB_EXCLUSIVE | CB_HALTED, CB_STOCK)) ||
        (c->pending == CB_VERIFY && !status_ok(c, CB_HOME, CB_EXCLUSIVE))) {
        (void)cb_disconnect(c);
        return -1;
    }
    return 0;
}

static int readback_ok(const uint8_t *expected, const uint8_t *actual,
                       const cb_case *item)
{
    const uint8_t *out = actual + item->input_bytes;
    const uint8_t *echo = out + item->output_bytes - 2u * CB_ROW;
    const uint8_t *p;
    if (memcmp(actual, expected, item->input_bytes) ||
        !filled(out, CB_ROW, 0xa5) || !filled(echo + CB_ROW, CB_ROW, 0xa5) ||
        memcmp(echo, expected + item->input_bytes - 2u * CB_ROW, CB_ROW))
        return 0;
    /* Outputs v2..v5 have two fewer leading vector rows than the inputs. */
    for (p = out + CB_ROW; p < echo; p += 4) {
        if (word(p) == UINT32_C(0xcccccccc) ||
            word(p) == word(expected + (p - out) + 2u * CB_ROW))
            return 0;
    }
    return 1;
}

static int run_case(cb_controller *c, uint8_t seq, const uint8_t *token,
                    uint8_t *payload, size_t *length)
{
    const cb_case *item;
    uint8_t prepared[1024];
    uint8_t *out;
    uint32_t started;
    size_t i, n, m;
    if (seq >= CB_CASE_COUNT || seq != c->sequence || filled(token, CB_ROW, 0))
        return 0;
    for (i = 0; i < seq; ++i)
        if (!memcmp(token, c->tokens[i], CB_ROW))
            return 0;
    item = &cb_cases[seq];
    n = item->input_bytes;
    m = item->output_bytes;
    out = prepared + n;
    memcpy(prepared, item->inputs, n - 2u * CB_ROW);
    memcpy(out - 2u * CB_ROW, token, CB_ROW);
    memset(out - CB_ROW, 0xa5, 2u * CB_ROW);
    memset(out + CB_ROW, 0xcc, m - 2u * CB_ROW);
    memset(out + m - CB_ROW, 0xa5, CB_ROW);

    if (!status_ok(c, CB_OWNED, CB_STOCK))
        return 0;
    started = now(c);
    if (c->hal.start(c->hal.ctx, seq, item->digest, prepared, item->input_bytes,
                     out, item->output_bytes, CB_TIMEOUT_MS) || overdue(c, started))
        return 0;
    started = now(c);
    if (c->hal.wait(c->hal.ctx, CB_TIMEOUT_MS) || overdue(c, started) ||
        !status_ok(c, CB_OWNED | CB_HALTED, CB_STOCK))
        return 0;
    /* No result is inherited from a previous exchange or the host inputs. */
    memset(payload, 0xcc, n + m);
    started = now(c);
    if (c->hal.readback(c->hal.ctx, payload, item->input_bytes,
                        payload + n, item->output_bytes, CB_TIMEOUT_MS) ||
        overdue(c, started) || !status_ok(c, CB_OWNED | CB_HALTED, CB_STOCK) ||
        !readback_ok(prepared, payload, item))
        return 0;
    memcpy(c->tokens[seq], token, CB_ROW);
    *length = n + m;
    if (++c->sequence == CB_CASE_COUNT)
        c->next = CB_STOP;
    return 1;
}

static int dispatch(cb_controller *c, const uint8_t *q, uint8_t *payload, size_t *length)
{
    uint8_t op = q[20], seq = q[21];
    if (!c->next || (op != c->next && !(c->next == CB_CASE && op == CB_STOP)) ||
        filled(q + 4, 16, 0) || (op != CB_INSPECT && memcmp(c->session, q + 4, 16)) ||
        (op != CB_CASE && (seq != 255 || !filled(q + 22, CB_ROW, 0))))
        return 0;
    if (op == CB_INSPECT) {
        if (!status_ok(c, CB_HOME, CB_EXCLUSIVE))
            return 0;
        memcpy(c->session, q + 4, 16);
        memcpy(payload, cb_suite, 32);
        memcpy(payload + 32, c->hal.build_id, 32);
        *length = 64;
        c->next = CB_ACQUIRE;
    } else if (op == CB_ACQUIRE) {
        if (!status_ok(c, CB_HOME, CB_EXCLUSIVE))
            return 0;
        c->pending = CB_STOP;  /* Ownership may change even on callback failure. */
        if (!action_ok(c, CB_ACQUIRE) || !status_ok(c, CB_OWNED, CB_STOCK))
            return 0;
        c->next = CB_CASE;
    } else if (op == CB_CASE) {
        return run_case(c, seq, q + 22, payload, length);
    } else {
        if (c->pending) {
            if (c->pending != op)
                return 0;
            cleanup_step(c);
        }
        if (c->uncertain)
            return 0;
        c->next = op == CB_VERIFY ? 0 : (uint8_t)(op + 1u);
    }
    return 1;
}

size_t cb_exchange(cb_controller *c, const uint8_t *request, size_t request_bytes,
                   uint8_t *reply, size_t capacity)
{
    uint8_t q[CB_REQUEST_BYTES];
    size_t n = 0, end;
    uint32_t checksum;
    int ok;
    if (!c || !c->hal.clock_ms || !request || request_bytes != CB_REQUEST_BYTES ||
        !reply || capacity < CB_REPLY_BYTES) {
        (void)cb_disconnect(c);
        return 0;
    }
    memcpy(q, request, sizeof q);
    ok = !expired(c) && !memcmp(q, "CBQ1", 4) &&
         crc32_ieee(q, 86) == word(q + 86) && dispatch(c, q, reply + 26, &n);
    if (!ok) {
        recover(c);
        memset(reply + 26, 0, CB_REPLY_BYTES - 26u);
        n = 0;
    }
    if (c->next)
        c->last_ms = now(c);
    memcpy(reply, "CBR1", 4);
    memcpy(reply + 4, q + 4, 18);
    reply[22] = (uint8_t)(ok ? 0 : (c->uncertain ? 2 : 1));
    reply[23] = c->hal.origin;
    reply[24] = (uint8_t)n;
    reply[25] = (uint8_t)(n >> 8);
    end = n + 26;
    checksum = crc32_ieee(reply, end);
    reply[end] = (uint8_t)checksum;
    reply[end+1] = (uint8_t)(checksum >> 8);
    reply[end+2] = (uint8_t)(checksum >> 16);
    reply[end+3] = (uint8_t)(checksum >> 24);
    return end + 4;
}
