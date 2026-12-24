#include "shiro_h2.h"

#include <string.h>

#define TYPE_DATA 0x0
#define TYPE_HEADERS 0x1
#define TYPE_PRIORITY 0x2
#define TYPE_RST_STREAM 0x3
#define TYPE_SETTINGS 0x4
#define TYPE_PUSH_PROMISE 0x5
#define TYPE_PING 0x6
#define TYPE_GOAWAY 0x7
#define TYPE_WINDOW_UPDATE 0x8
#define TYPE_CONTINUATION 0x9

#define FLAG_END_STREAM 0x1
#define FLAG_ACK 0x1
#define FLAG_END_HEADERS 0x4
#define FLAG_PADDED 0x8
#define FLAG_PRIORITY 0x20

#define SETTINGS_ENABLE_PUSH 0x2
#define SETTINGS_INITIAL_WINDOW_SIZE 0x4
#define SETTINGS_MAX_FRAME_SIZE 0x5
#define SETTINGS_ENABLE_CONNECT_PROTOCOL 0x8

static uint32_t read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void write_u32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static shiro_status append_frame(shiro_h2 *h2, uint8_t type, uint8_t flags, uint32_t stream,
                                 const uint8_t *payload, size_t payload_len) {
    uint8_t *out;
    if (!h2 || payload_len > 0xffffffu) return SHIRO_E_ARG;
    if (h2->out_len > SHIRO_H2_OUT_MAX - 9u || payload_len > SHIRO_H2_OUT_MAX - h2->out_len - 9u) return SHIRO_E_LIMIT;
    out = h2->out + h2->out_len;
    out[0] = (uint8_t)(payload_len >> 16);
    out[1] = (uint8_t)(payload_len >> 8);
    out[2] = (uint8_t)payload_len;
    out[3] = type;
    out[4] = flags;
    write_u32(out + 5, stream & 0x7fffffffu);
    if (payload_len) memcpy(out + 9, payload, payload_len);
    h2->out_len += 9 + payload_len;
    return SHIRO_OK;
}

static shiro_status append_settings(shiro_h2 *h2) {
    static const struct { uint16_t id; uint32_t value; } values[] = {
        {SETTINGS_ENABLE_PUSH, 0},
        {SETTINGS_INITIAL_WINDOW_SIZE, 1048576u},
        {SETTINGS_ENABLE_CONNECT_PROTOCOL, 1},
    };
    uint8_t entries[sizeof(values) / sizeof(values[0]) * 6];
    size_t i;
    for (i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        entries[i * 6] = (uint8_t)(values[i].id >> 8);
        entries[i * 6 + 1] = (uint8_t)values[i].id;
        write_u32(entries + i * 6 + 2, values[i].value);
    }
    return append_frame(h2, TYPE_SETTINGS, 0, 0, entries, sizeof(entries));
}

void shiro_h2_init(shiro_h2 *h2) {
    if (!h2) return;
    memset(h2, 0, sizeof(*h2));
    h2->send_window = 65535;
    h2->stream_send_window = 65535;
    h2->peer_initial_window = 65535;
    h2->peer_max_frame = SHIRO_H2_MAX_FRAME;
    shiro_hpack_init(&h2->hpack);
}

shiro_status shiro_h2_begin(shiro_h2 *h2) {
    static const uint8_t preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    uint8_t update[4];
    shiro_status status;
    if (!h2) return SHIRO_E_ARG;
    if (h2->out_len) return SHIRO_E_STATE;
    memcpy(h2->out, preface, sizeof(preface) - 1);
    h2->out_len = sizeof(preface) - 1;
    status = append_settings(h2);
    if (status != SHIRO_OK) return status;
    write_u32(update, 1048576u - 65535u);
    return append_frame(h2, TYPE_WINDOW_UPDATE, 0, 0, update, sizeof(update));
}

static int header_text_ok(const char *text) {
    if (!text || !text[0]) return 0;
    while (*text) {
        if (*text == '\r' || *text == '\n' || *text == '\0') return 0;
        ++text;
    }
    return 1;
}

shiro_status shiro_h2_request(shiro_h2 *h2, const char *authority, const char *scheme, const char *path,
                              const char *protocol, const shiro_h2_header *extra, size_t extra_count) {
    uint8_t block[4096];
    size_t len = 0, i;
    shiro_status status;
    if (!h2 || !authority || !scheme || !path || !protocol) return SHIRO_E_ARG;
    if (!header_text_ok(authority) || !header_text_ok(scheme) || !header_text_ok(path) || !header_text_ok(protocol)) return SHIRO_E_ARG;
    for (i = 0; i < extra_count; ++i) {
        if (!extra || !header_text_ok(extra[i].name) || !header_text_ok(extra[i].value)) return SHIRO_E_ARG;
        if (extra[i].name[0] == ':') return SHIRO_E_ARG;
    }
    status = shiro_hpack_put_literal(block, sizeof(block), &len, ":method", "CONNECT");
    if (status == SHIRO_OK) status = shiro_hpack_put_literal(block, sizeof(block), &len, ":protocol", protocol);
    if (status == SHIRO_OK) status = shiro_hpack_put_literal(block, sizeof(block), &len, ":scheme", scheme);
    if (status == SHIRO_OK) status = shiro_hpack_put_literal(block, sizeof(block), &len, ":authority", authority);
    if (status == SHIRO_OK) status = shiro_hpack_put_literal(block, sizeof(block), &len, ":path", path);
    if (status == SHIRO_OK) status = shiro_hpack_put_literal(block, sizeof(block), &len, "capsule-protocol", "?1");
    for (i = 0; status == SHIRO_OK && i < extra_count; ++i)
        status = shiro_hpack_put_literal(block, sizeof(block), &len, extra[i].name, extra[i].value);
    if (status != SHIRO_OK) return status;
    return append_frame(h2, TYPE_HEADERS, FLAG_END_HEADERS, SHIRO_H2_STREAM_ID, block, len);
}

static void flush_data(shiro_h2 *h2) {
    while (h2->send_len > 0 && h2->send_window > 0 && h2->stream_send_window > 0) {
        size_t available = SHIRO_H2_OUT_MAX - h2->out_len;
        size_t maximum = h2->send_len;
        if (maximum > h2->peer_max_frame) maximum = h2->peer_max_frame;
        if ((int64_t)maximum > h2->send_window) maximum = (size_t)h2->send_window;
        if ((int64_t)maximum > h2->stream_send_window) maximum = (size_t)h2->stream_send_window;
        if (available <= 9u || maximum > available - 9u) {
            if (available <= 9u) break;
            maximum = available - 9u;
        }
        if (maximum == 0) break;
        if (append_frame(h2, TYPE_DATA, 0, SHIRO_H2_STREAM_ID, h2->send, maximum) != SHIRO_OK) break;
        memmove(h2->send, h2->send + maximum, h2->send_len - maximum);
        h2->send_len -= maximum;
        h2->send_window -= (int64_t)maximum;
        h2->stream_send_window -= (int64_t)maximum;
    }
}

shiro_status shiro_h2_send_data(shiro_h2 *h2, const uint8_t *data, size_t len) {
    if (!h2 || !data || !len) return SHIRO_E_ARG;
    if (!shiro_h2_ready(h2)) return SHIRO_E_STATE;
    if (len > SHIRO_H2_SEND_MAX - h2->send_len) return SHIRO_E_LIMIT;
    memcpy(h2->send + h2->send_len, data, len);
    h2->send_len += len;
    flush_data(h2);
    return SHIRO_OK;
}

static shiro_status decode_headers(shiro_h2 *h2, int end_stream) {
    shiro_hpack_header headers[SHIRO_HPACK_MAX_HEADERS];
    size_t count = 0, i;
    shiro_status status = shiro_hpack_decode(&h2->hpack, h2->header_block, h2->header_len, headers, SHIRO_HPACK_MAX_HEADERS, &count);
    if (status != SHIRO_OK) goto done;
    h2->response_status = 0;
    for (i = 0; i < count; ++i) {
        if (strcmp(headers[i].name, ":status") == 0) {
            const char *value = headers[i].value;
            if (strlen(value) != 3 || value[0] < '1' || value[0] > '5' || value[1] < '0' || value[1] > '9' || value[2] < '0' || value[2] > '9') {
                status = SHIRO_E_MALFORMED;
                goto done;
            }
            h2->response_status = (value[0] - '0') * 100 + (value[1] - '0') * 10 + (value[2] - '0');
        }
    }
    if (h2->response_status == 0) { status = SHIRO_E_MALFORMED; goto done; }
    if (h2->response_status >= 100 && h2->response_status <= 199) h2->response_status = 0;
    if (end_stream) h2->closed = 1;
done:
    h2->header_len = 0;
    h2->header_open = 0;
    return status;
}

static shiro_status finish_headers(shiro_h2 *h2, int end_stream) {
    shiro_status status = decode_headers(h2, end_stream);
    if (status == SHIRO_OK && h2->response_status >= 300) h2->closed = 1;
    return status;
}

static shiro_status handle_settings(shiro_h2 *h2, uint8_t flags, const uint8_t *payload, size_t len) {
    size_t i;
    if (flags & FLAG_ACK) return len == 0 ? SHIRO_OK : SHIRO_E_MALFORMED;
    if (len % 6 != 0) return SHIRO_E_MALFORMED;
    for (i = 0; i < len; i += 6) {
        uint32_t id = ((uint32_t)payload[i] << 8) | payload[i + 1];
        uint32_t value = read_u32(payload + i + 2);
        if (id == SETTINGS_INITIAL_WINDOW_SIZE) {
            int64_t delta = (int64_t)value - (int64_t)h2->peer_initial_window;
            h2->peer_initial_window = value;
            h2->stream_send_window += delta;
            if (h2->stream_send_window > 0x7fffffffLL) h2->stream_send_window = 0x7fffffffLL;
        } else if (id == SETTINGS_MAX_FRAME_SIZE) {
            if (value < 16384 || value > 16777215) return SHIRO_E_MALFORMED;
            h2->peer_max_frame = value;
        }
    }
    if (append_frame(h2, TYPE_SETTINGS, FLAG_ACK, 0, NULL, 0) != SHIRO_OK) return SHIRO_E_LIMIT;
    flush_data(h2);
    return SHIRO_OK;
}

static shiro_status handle_window_update(shiro_h2 *h2, const uint8_t *payload, size_t len, uint32_t stream) {
    uint32_t increment;
    if (len != 4) return SHIRO_E_MALFORMED;
    increment = read_u32(payload) & 0x7fffffffu;
    if (increment == 0) return SHIRO_E_MALFORMED;
    if (stream == 0) h2->send_window += increment;
    else if (stream == SHIRO_H2_STREAM_ID) h2->stream_send_window += increment;
    else return SHIRO_OK;
    if (h2->send_window > 0x7fffffffLL) h2->send_window = 0x7fffffffLL;
    if (h2->stream_send_window > 0x7fffffffLL) h2->stream_send_window = 0x7fffffffLL;
    flush_data(h2);
    return SHIRO_OK;
}

static shiro_status handle_frame(shiro_h2 *h2, uint8_t type, uint8_t flags, uint32_t stream,
                                 const uint8_t *payload, size_t len,
                                 void (*data)(void *, const uint8_t *, size_t), void *context) {
    switch (type) {
    case TYPE_DATA: {
        const uint8_t *bytes = payload;
        size_t length = len;
        uint8_t update[4];
        if (stream != SHIRO_H2_STREAM_ID) return SHIRO_E_MALFORMED;
        if (flags & FLAG_PADDED) {
            size_t pad;
            if (length < 1) return SHIRO_E_MALFORMED;
            pad = bytes[0];
            ++bytes; --length;
            if (pad > length) return SHIRO_E_MALFORMED;
            length -= pad;
        }
        if (length > 0 && data) data(context, bytes, length);
        if (flags & FLAG_END_STREAM) h2->closed = 1;
        if (len > 0) {
            write_u32(update, (uint32_t)len);
            if (append_frame(h2, TYPE_WINDOW_UPDATE, 0, 0, update, 4) != SHIRO_OK ||
                append_frame(h2, TYPE_WINDOW_UPDATE, 0, SHIRO_H2_STREAM_ID, update, 4) != SHIRO_OK) return SHIRO_E_LIMIT;
        }
        return SHIRO_OK;
    }
    case TYPE_HEADERS: {
        const uint8_t *block = payload;
        size_t block_len = len;
        if (stream != SHIRO_H2_STREAM_ID || h2->header_open) return SHIRO_E_MALFORMED;
        if (flags & FLAG_PADDED) {
            size_t pad;
            if (block_len < 1) return SHIRO_E_MALFORMED;
            pad = block[0];
            ++block; --block_len;
            if (pad > block_len) return SHIRO_E_MALFORMED;
            block_len -= pad;
        }
        if (flags & FLAG_PRIORITY) {
            if (block_len < 5) return SHIRO_E_MALFORMED;
            block += 5;
            block_len -= 5;
        }
        if (block_len > sizeof(h2->header_block)) return SHIRO_E_LIMIT;
        memcpy(h2->header_block, block, block_len);
        h2->header_len = block_len;
        if (flags & FLAG_END_HEADERS) return finish_headers(h2, (flags & FLAG_END_STREAM) != 0);
        h2->header_open = 1;
        return SHIRO_OK;
    }
    case TYPE_CONTINUATION:
        if (stream != SHIRO_H2_STREAM_ID || !h2->header_open) return SHIRO_E_MALFORMED;
        if (len > sizeof(h2->header_block) - h2->header_len) return SHIRO_E_LIMIT;
        memcpy(h2->header_block + h2->header_len, payload, len);
        h2->header_len += len;
        if (flags & FLAG_END_HEADERS) return finish_headers(h2, 0);
        return SHIRO_OK;
    case TYPE_SETTINGS:
        if (stream != 0) return SHIRO_E_MALFORMED;
        return handle_settings(h2, flags, payload, len);
    case TYPE_WINDOW_UPDATE:
        return handle_window_update(h2, payload, len, stream);
    case TYPE_PING:
        if (stream != 0 || len != 8) return SHIRO_E_MALFORMED;
        if (flags & FLAG_ACK) {
            h2->ping_inflight = 0;
            h2->ping_acknowledged = 1;
            return SHIRO_OK;
        }
        return append_frame(h2, TYPE_PING, FLAG_ACK, 0, payload, 8) == SHIRO_OK ? SHIRO_OK : SHIRO_E_LIMIT;
    case TYPE_GOAWAY:
        if (stream != 0 || len < 8) return SHIRO_E_MALFORMED;
        h2->goaway_error = (int)read_u32(payload + 4);
        h2->closed = 1;
        return SHIRO_OK;
    case TYPE_RST_STREAM:
        if (stream == SHIRO_H2_STREAM_ID) h2->closed = 1;
        return SHIRO_OK;
    case TYPE_PRIORITY:
        return SHIRO_OK;
    case TYPE_PUSH_PROMISE:
        return SHIRO_E_UNSUPPORTED;
    default:
        return SHIRO_OK;
    }
}

shiro_status shiro_h2_process(shiro_h2 *h2, const uint8_t *input, size_t len,
                              void (*data)(void *context, const uint8_t *bytes, size_t length), void *context) {
    size_t i;
    if (!h2 || !input) return SHIRO_E_ARG;
    for (i = 0; i < len; ++i) {
        h2->frame[h2->frame_len++] = input[i];
        if (h2->frame_len < 9) continue;
        {
            size_t payload_len = ((size_t)h2->frame[0] << 16) | ((size_t)h2->frame[1] << 8) | h2->frame[2];
            uint8_t type = h2->frame[3], flags = h2->frame[4];
            uint32_t stream = read_u32(h2->frame + 5) & 0x7fffffffu;
            shiro_status status;
            if (payload_len > SHIRO_H2_MAX_FRAME) return SHIRO_E_LIMIT;
            if (h2->frame_len < 9 + payload_len) continue;
            status = handle_frame(h2, type, flags, stream, h2->frame + 9, payload_len, data, context);
            if (status != SHIRO_OK) return status;
            h2->frame_len = 0;
        }
    }
    return SHIRO_OK;
}

const uint8_t *shiro_h2_output(shiro_h2 *h2, size_t *len) {
    if (len) *len = h2 ? h2->out_len : 0;
    return h2 ? h2->out : NULL;
}

void shiro_h2_consume(shiro_h2 *h2, size_t len) {
    if (!h2 || len == 0) return;
    if (len >= h2->out_len) { h2->out_len = 0; }
    else {
        memmove(h2->out, h2->out + len, h2->out_len - len);
        h2->out_len -= len;
    }
    flush_data(h2);
}

int shiro_h2_ready(const shiro_h2 *h2) {
    return h2 && h2->response_status >= 200 && h2->response_status <= 299 && !h2->closed;
}

int shiro_h2_closed(const shiro_h2 *h2) {
    return h2 ? h2->closed : 1;
}

int shiro_h2_status(const shiro_h2 *h2) {
    return h2 ? h2->response_status : 0;
}

shiro_status shiro_h2_ping(shiro_h2 *h2, const uint8_t payload[8]) {
    shiro_status status;
    if (!h2 || !payload) return SHIRO_E_ARG;
    status = append_frame(h2, TYPE_PING, 0, 0, payload, 8);
    if (status == SHIRO_OK) {
        h2->ping_inflight = 1;
        h2->ping_acknowledged = 0;
    }
    return status;
}
