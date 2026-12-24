#include <string.h>

#include "test_util.h"
#include "shiro_hpack.h"

static void decode_one(const unsigned char *block, size_t length, const char *name, const char *value) {
    shiro_hpack state;
    shiro_hpack_header headers[SHIRO_HPACK_MAX_HEADERS];
    size_t count = 0;
    shiro_hpack_init(&state);
    CHECK_INT(shiro_hpack_decode(&state, block, length, headers, SHIRO_HPACK_MAX_HEADERS, &count), SHIRO_OK);
    CHECK_INT(count, 1);
    CHECK_STR(headers[0].name, name);
    CHECK_STR(headers[0].value, value);
}

int main(void) {
    static const unsigned char get[] = {0x82};
    static const unsigned char status[] = {0x88};
    static const unsigned char literal[] = {
        0x40, 0x0a, 'c','u','s','t','o','m','-','k','e','y',
        0x0d, 'c','u','s','t','o','m','-','h','e','a','d','e','r'
    };
    static const unsigned char huffman[] = {
        0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    shiro_hpack state;
    shiro_hpack_header headers[SHIRO_HPACK_MAX_HEADERS];
    size_t count = 0;
    unsigned char encoded[256];
    size_t encoded_len = 0;
    decode_one(get, sizeof(get), ":method", "GET");
    decode_one(status, sizeof(status), ":status", "200");
    decode_one(huffman, sizeof(huffman), ":authority", "www.example.com");
    shiro_hpack_init(&state);
    CHECK_INT(shiro_hpack_decode(&state, literal, sizeof(literal), headers, SHIRO_HPACK_MAX_HEADERS, &count), SHIRO_OK);
    CHECK_INT(count, 1);
    CHECK_STR(headers[0].name, "custom-key");
    CHECK_STR(headers[0].value, "custom-header");
    {
        unsigned char next[] = {0xbe};
        CHECK_INT(shiro_hpack_decode(&state, next, sizeof(next), headers, SHIRO_HPACK_MAX_HEADERS, &count), SHIRO_OK);
        CHECK_INT(count, 1);
        CHECK_STR(headers[0].name, "custom-key");
        CHECK_STR(headers[0].value, "custom-header");
    }
    CHECK_INT(shiro_hpack_put_literal(encoded, sizeof(encoded), &encoded_len, ":method", "CONNECT"), SHIRO_OK);
    CHECK_INT(shiro_hpack_put_literal(encoded, sizeof(encoded), &encoded_len, "x-test", "value"), SHIRO_OK);
    shiro_hpack_init(&state);
    CHECK_INT(shiro_hpack_decode(&state, encoded, encoded_len, headers, SHIRO_HPACK_MAX_HEADERS, &count), SHIRO_OK);
    CHECK_INT(count, 2);
    CHECK_STR(headers[0].name, ":method");
    CHECK_STR(headers[0].value, "CONNECT");
    CHECK_STR(headers[1].name, "x-test");
    CHECK_STR(headers[1].value, "value");
    {
        unsigned char too_short[] = {0x40, 0x05, 'a'};
        CHECK(shiro_hpack_decode(&state, too_short, sizeof(too_short), headers, SHIRO_HPACK_MAX_HEADERS, &count) != SHIRO_OK);
    }
    {
        unsigned char zero_index[] = {0x80};
        CHECK(shiro_hpack_decode(&state, zero_index, sizeof(zero_index), headers, SHIRO_HPACK_MAX_HEADERS, &count) != SHIRO_OK);
    }
    {
        unsigned char table_clear[] = {0x20};
        CHECK_INT(shiro_hpack_decode(&state, table_clear, sizeof(table_clear), headers, SHIRO_HPACK_MAX_HEADERS, &count), SHIRO_OK);
        CHECK_INT(count, 0);
        CHECK_INT(state.count, 0);
    }
    puts("hpack ok");
    return 0;
}
