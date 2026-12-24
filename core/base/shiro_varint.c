#include "shiro_varint.h"

size_t shiro_varint_len(uint64_t value) {
    if (value < (1ull << 6)) return 1;
    if (value < (1ull << 14)) return 2;
    if (value < (1ull << 30)) return 4;
    if (value <= SHIRO_VARINT_MAX_VALUE) return 8;
    return 0;
}

size_t shiro_varint_put(uint8_t *out, size_t cap, uint64_t value) {
    size_t length;
    if (!out || value > SHIRO_VARINT_MAX_VALUE) return 0;
    length = shiro_varint_len(value);
    if (length == 0 || cap < length) return 0;
    if (length == 1) out[0] = (uint8_t)value;
    else if (length == 2) {
        out[0] = (uint8_t)(0x40u | (value >> 8));
        out[1] = (uint8_t)value;
    } else if (length == 4) {
        out[0] = (uint8_t)(0x80u | (value >> 24));
        out[1] = (uint8_t)(value >> 16);
        out[2] = (uint8_t)(value >> 8);
        out[3] = (uint8_t)value;
    } else {
        out[0] = (uint8_t)(0xc0u | (value >> 56));
        out[1] = (uint8_t)(value >> 48);
        out[2] = (uint8_t)(value >> 40);
        out[3] = (uint8_t)(value >> 32);
        out[4] = (uint8_t)(value >> 24);
        out[5] = (uint8_t)(value >> 16);
        out[6] = (uint8_t)(value >> 8);
        out[7] = (uint8_t)value;
    }
    return length;
}

shiro_status shiro_varint_get(const uint8_t *data, size_t len, size_t *pos, uint64_t *value) {
    uint8_t first;
    size_t length, i;
    uint64_t result;
    if (!data || !pos || !value) return SHIRO_E_ARG;
    if (*pos >= len) return SHIRO_E_MALFORMED;
    first = data[*pos];
    length = (size_t)1u << (first >> 6);
    if (length > len - *pos) return SHIRO_E_MALFORMED;
    result = first & 0x3fu;
    for (i = 1; i < length; ++i) result = (result << 8) | data[*pos + i];
    *pos += length;
    *value = result;
    return SHIRO_OK;
}
