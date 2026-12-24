#include "shiro_base64.h"

#include <string.h>

static const char b64_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

shiro_status shiro_base64_encode(const uint8_t *data, size_t len, char *out, size_t cap, size_t *out_len) {
    size_t need = (len + 2) / 3 * 4, i, o = 0;
    if (out_len) *out_len = 0;
    if (!out || !out_len || (len && !data)) return SHIRO_E_ARG;
    if (cap < need + 1) return SHIRO_E_LIMIT;
    for (i = 0; i + 3 <= len; i += 3) {
        uint32_t v = (uint32_t)data[i] << 16 | (uint32_t)data[i + 1] << 8 | data[i + 2];
        out[o++] = b64_alphabet[v >> 18 & 63];
        out[o++] = b64_alphabet[v >> 12 & 63];
        out[o++] = b64_alphabet[v >> 6 & 63];
        out[o++] = b64_alphabet[v & 63];
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)data[i] << 16;
        out[o++] = b64_alphabet[v >> 18 & 63];
        out[o++] = b64_alphabet[v >> 12 & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2) {
        uint32_t v = (uint32_t)data[i] << 16 | (uint32_t)data[i + 1] << 8;
        out[o++] = b64_alphabet[v >> 18 & 63];
        out[o++] = b64_alphabet[v >> 12 & 63];
        out[o++] = b64_alphabet[v >> 6 & 63];
        out[o++] = '=';
    }
    out[o] = 0;
    *out_len = o;
    return SHIRO_OK;
}

static int b64_value(char c) {
    const char *p = memchr(b64_alphabet, c, 64);
    return c && p ? (int)(p - b64_alphabet) : -1;
}

shiro_status shiro_base64_decode(const char *text, size_t text_len, uint8_t *out, size_t cap, size_t *out_len) {
    size_t i, o = 0;
    if (out_len) *out_len = 0;
    if (!text || !out_len || (cap && !out)) return SHIRO_E_ARG;
    if (text_len % 4 != 0) return SHIRO_E_MALFORMED;
    for (i = 0; i < text_len; i += 4) {
        int a = b64_value(text[i]), b = b64_value(text[i + 1]), c, d;
        int last = i + 4 == text_len;
        uint32_t v;
        if (a < 0 || b < 0) return SHIRO_E_MALFORMED;
        if (last && text[i + 2] == '=') {
            if (text[i + 3] != '=' || (b & 15) != 0) return SHIRO_E_MALFORMED;
            if (cap - o < 1) return SHIRO_E_LIMIT;
            out[o++] = (uint8_t)(a << 2 | b >> 4);
            continue;
        }
        c = b64_value(text[i + 2]);
        if (c < 0) return SHIRO_E_MALFORMED;
        if (last && text[i + 3] == '=') {
            if ((c & 3) != 0) return SHIRO_E_MALFORMED;
            if (cap - o < 2) return SHIRO_E_LIMIT;
            v = (uint32_t)a << 10 | (uint32_t)b << 4 | (uint32_t)c >> 2;
            out[o++] = (uint8_t)(v >> 8);
            out[o++] = (uint8_t)v;
            continue;
        }
        d = b64_value(text[i + 3]);
        if (d < 0) return SHIRO_E_MALFORMED;
        if (cap - o < 3) return SHIRO_E_LIMIT;
        v = (uint32_t)a << 18 | (uint32_t)b << 12 | (uint32_t)c << 6 | (uint32_t)d;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)(v >> 8);
        out[o++] = (uint8_t)v;
    }
    *out_len = o;
    return SHIRO_OK;
}

