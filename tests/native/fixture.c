/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Host-only mock for the fixed bench controller. No target transport.
 * Tests supply synthetic arithmetic answers in a separate test header.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "ceva_bench.h"
#include "ceva_service.h"
#include "answers.h"

#define ROW 64u
#define MAX_RESULT (4u * ROW)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

enum phase { AT_REST, CLAIMING, OWNED, STARTED, HALTED, RETURNED,
             STOPPING, STOPPED, RELEASING, RELEASED, VERIFIED };

struct mock {
    const char *fault;
    enum phase phase;
    unsigned checks;
    uint32_t now;
    unsigned current;
    uint8_t inputs[MAX_RESULT + 5u * ROW];
    uint8_t outputs[MAX_RESULT + 3u * ROW];
    uint16_t in_len, out_len;
};

static int is_fault(const struct mock *m, const char *name)
{
    return strcmp(m->fault, name) == 0;
}

static int recognized(const char *name)
{
    static const char *const choices[] = {
        "ok", "service", "inspect", "busy", "acquire", "start", "wrong_program", "timeout", "clock",
        "dma", "halt", "readback", "input", "guard", "stale", "blank",
        "poison", "mismatch", "stop", "release", "verify", "idle", "disconnect"
    };
    size_t i;
    for (i = 0; i < ARRAY_SIZE(choices); ++i)
        if (strcmp(name, choices[i]) == 0)
            return 1;
    return 0;
}

static void record(const char *callback)
{
    fputs(callback, stderr);
    fputc('\n', stderr);
    fflush(stderr);
}

static void transition(struct mock *m, enum phase phase)
{
    m->phase = phase;
    m->checks = 0;
}

static int bounded(uint32_t timeout)
{
    return timeout != 0 && timeout <= CB_TIMEOUT_MS;
}

static uint32_t clock_ms(void *ctx)
{
    return ((const struct mock *)ctx)->now;
}

static int status(void *ctx, uint32_t *flags, uint32_t timeout)
{
    struct mock *m = (struct mock *)ctx;
    uint32_t bits = CB_VOLATILE | CB_WATCHDOG | CB_TX_DISABLED | CB_DMA_IDLE;
    record("status");
    if (!flags || !bounded(timeout))
        return -1;
    if (m->phase == AT_REST && is_fault(m, "inspect"))
        return -1;
    if (m->phase == AT_REST || m->phase == RELEASED || m->phase == VERIFIED) {
        bits |= CB_STOCK | CB_IDLE | CB_AVAILABLE;
        if (is_fault(m, "busy"))
            bits &= ~(uint32_t)CB_IDLE;
    } else {
        bits |= CB_EXCLUSIVE | CB_VECTORS;
        if (m->phase == HALTED || m->phase == RETURNED || m->phase == STOPPED)
            bits |= CB_HALTED;
        if (m->phase == HALTED && is_fault(m, "dma"))
            bits &= ~(uint32_t)CB_DMA_IDLE;
        if (m->phase == HALTED && is_fault(m, "halt"))
            bits &= ~(uint32_t)CB_HALTED;
    }
    ++m->checks;
    *flags = bits;
    return 0;
}

static int action(void *ctx, uint8_t op, uint32_t timeout)
{
    struct mock *m = (struct mock *)ctx;
    switch (op) {
    case CB_ACQUIRE:
        record("acquire");
        if (m->phase != AT_REST || m->checks < 2 || !bounded(timeout))
            return -1;
        transition(m, CLAIMING);
        if (is_fault(m, "acquire"))
            return -1;
        transition(m, OWNED);
        return 0;
    case CB_STOP:
        record("stop");
        if (m->phase < CLAIMING || m->phase >= STOPPING || !bounded(timeout))
            return -1;
        transition(m, STOPPING);
        if (is_fault(m, "stop"))
            return -1;
        transition(m, STOPPED);
        return 0;
    case CB_RELEASE:
        record("release");
        if ((m->phase != STOPPED && m->phase != STOPPING) || !bounded(timeout))
            return -1;
        transition(m, RELEASING);
        if (is_fault(m, "release"))
            return -1;
        transition(m, RELEASED);
        return 0;
    case CB_VERIFY:
        record("verify");
        if (m->phase != RELEASED || is_fault(m, "verify") || !bounded(timeout))
            return -1;
        transition(m, VERIFIED);
        return 0;
    default:
        return -1;
    }
}

static int filled(const uint8_t *data, size_t n, uint8_t byte)
{
    size_t i;
    for (i = 0; i < n; ++i)
        if (data[i] != byte)
            return 0;
    return 1;
}

static int start(void *ctx, uint8_t slot, const uint8_t *digest,
                 const uint8_t *inputs, uint16_t input_bytes,
                 const uint8_t *outputs, uint16_t output_bytes, uint32_t timeout)
{
    struct mock *m = (struct mock *)ctx;
    uint8_t resident[32];
    record("start");
    if ((m->phase != OWNED && m->phase != RETURNED) || m->checks < 2 ||
        !bounded(timeout) || slot != m->current || slot >= ARRAY_SIZE(cb_answers) ||
        slot >= ARRAY_SIZE(cb_answer_digests) || !digest || !inputs || !outputs)
        return -1;
    memcpy(resident, cb_answer_digests[slot], sizeof resident);
    if (is_fault(m, "wrong_program"))
        resident[0] ^= 1;
    if (memcmp(resident, digest, sizeof resident) != 0)
        return -1;
    if (output_bytes < 4u * ROW || output_bytes > sizeof m->outputs ||
        output_bytes % ROW || input_bytes != output_bytes + 2u * ROW ||
        input_bytes > sizeof m->inputs)
        return -1;
    if (!filled(inputs, ROW, 0xa5) ||
        !filled(inputs + input_bytes - ROW, ROW, 0xa5) ||
        !filled(outputs, ROW, 0xa5) ||
        !filled(outputs + output_bytes - ROW, ROW, 0xa5) ||
        !filled(outputs + ROW, output_bytes - 2u * ROW, 0xcc))
        return -1;
    if (is_fault(m, "start"))
        return -1;
    m->in_len = input_bytes;
    m->out_len = output_bytes;
    memcpy(m->inputs, inputs, input_bytes);
    memcpy(m->outputs, outputs, output_bytes);
    transition(m, STARTED);
    return 0;
}

static int wait_for_halt(void *ctx, uint32_t timeout)
{
    struct mock *m = (struct mock *)ctx;
    record("wait");
    if (m->phase != STARTED || !bounded(timeout) || is_fault(m, "timeout"))
        return -1;
    if (is_fault(m, "clock"))
        m->now += CB_TIMEOUT_MS + 1u;
    transition(m, HALTED);
    return 0;
}

static int readback(void *ctx, uint8_t *inputs, uint16_t input_bytes,
                    uint8_t *outputs, uint16_t output_bytes, uint32_t timeout)
{
    struct mock *m = (struct mock *)ctx;
    record("readback");
    if (m->phase != HALTED || !m->checks || !bounded(timeout) || !inputs || !outputs ||
        m->in_len != input_bytes || m->out_len != output_bytes || is_fault(m, "readback"))
        return -1;
    /* Only the result rows come from the synthetic oracle. Echo the exact
       challenge and preserve the controller's initial guards and input. */
    memcpy(inputs, m->inputs, input_bytes);
    memcpy(outputs, m->outputs, output_bytes);
    memcpy(outputs + ROW, cb_answers[m->current], output_bytes - 3u * ROW);
    memcpy(outputs + output_bytes - 2u * ROW, inputs + input_bytes - 2u * ROW, ROW);
    if (is_fault(m, "input"))
        inputs[ROW] ^= 1;
    if (is_fault(m, "guard"))
        outputs[output_bytes - 1u] ^= 1;
    if (is_fault(m, "stale"))
        outputs[output_bytes - 2u * ROW] ^= 1;
    if (is_fault(m, "blank"))
        memset(outputs + ROW, 0xcc, 4);
    if (is_fault(m, "poison"))
        memcpy(outputs + ROW, inputs + 3u * ROW, 4);
    if (m->current == 0 && is_fault(m, "mismatch"))
        outputs[ROW] ^= 1;
    ++m->current;
    transition(m, RETURNED);
    return 0;
}

/* Test pipes deliberately fragment each frame. These blocking callbacks are
 * only for the supervised host test process, never a physical transport. */
static int receive(void *ctx, uint8_t *data, size_t n, uint32_t timeout)
{
    size_t got;
    (void)ctx;
    if (!timeout || timeout > CB_POLL_MS)
        return -1;
    got = fread(data, 1, n > 31 ? 31 : n, stdin);
    return got ? (int)got : -1;
}

static int transmit(void *ctx, const uint8_t *data, size_t n, uint32_t timeout)
{
    size_t sent;
    (void)ctx;
    if (!timeout || timeout > CB_POLL_MS)
        return -1;
    sent = fwrite(data, 1, n > 103 ? 103 : n, stdout);
    return sent && !fflush(stdout) ? (int)sent : -1;
}

int main(int argc, char **argv)
{
    cb_controller controller;
    cb_hal hal;
    struct mock state;
    uint8_t request[CB_REQUEST_BYTES], reply[CB_REPLY_BYTES];
    int result = 0;
    memset(&state, 0, sizeof state);
    state.fault = argc == 2 ? argv[1] : "ok";
    if (argc > 2 || !recognized(state.fault))
        return 2;
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) == -1 ||
        _setmode(_fileno(stdout), _O_BINARY) == -1)
        return 2;
#endif
    memset(&hal, 0, sizeof hal);
    hal.ctx = &state;
    hal.origin = CB_MOCK;
    memset(hal.build_id, 0x4d, sizeof hal.build_id);
    hal.clock_ms = clock_ms;
    hal.status = status;
    hal.action = action;
    hal.start = start;
    hal.wait = wait_for_halt;
    hal.readback = readback;
    if (is_fault(&state, "service")) {
        cb_stream io = {&state, receive, transmit};
        return cb_serve(&hal, &io);
    }
    if (cb_init(&controller, &hal) != 0)
        return 2;
    for (;;) {
        size_t got = fread(request, 1, sizeof request, stdin);
        size_t n;
        if (got != sizeof request) {
            if (got != 0 || ferror(stdin))
                result = 1;
            break;
        }
        n = cb_exchange(&controller, request, got, reply, sizeof reply);
        if (!n || n > sizeof reply || fwrite(reply, 1, n, stdout) != n || fflush(stdout)) {
            result = 1;
            break;
        }
        if (state.phase == OWNED && is_fault(&state, "disconnect"))
            break;
        if (state.phase == OWNED && is_fault(&state, "idle")) {
            state.now += CB_IDLE_MS + 1u;
            (void)cb_tick(&controller);
        }
    }
    if (cb_disconnect(&controller) != 0)
        result = 1;
    return result;
}
