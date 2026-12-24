#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); exit(1); } } while (0)
#define CHECK_INT(actual, expected) do { long long a_ = (long long)(actual), e_ = (long long)(expected); if (a_ != e_) { fprintf(stderr, "%s:%d: %s is %lld, expected %lld\n", __FILE__, __LINE__, #actual, a_, e_); exit(1); } } while (0)
#define CHECK_STR(actual, expected) do { const char *a_ = (actual), *e_ = (expected); if (!a_ || strcmp(a_, e_) != 0) { fprintf(stderr, "%s:%d: %s is %s, expected %s\n", __FILE__, __LINE__, #actual, a_ ? a_ : "(null)", e_); exit(1); } } while (0)

static inline int test_hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline size_t test_hex(const char *text, unsigned char *out, size_t cap) {
    size_t length = strlen(text), i;
    if (length % 2) return 0;
    length /= 2;
    if (length > cap) return 0;
    for (i = 0; i < length; ++i) {
        int high = test_hex_value(text[i * 2]), low = test_hex_value(text[i * 2 + 1]);
        if (high < 0 || low < 0) return 0;
        out[i] = (unsigned char)((high << 4) | low);
    }
    return length;
}

#endif
