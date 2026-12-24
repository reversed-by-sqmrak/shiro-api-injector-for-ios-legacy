#include "shiro_nat64.h"

#include <stdio.h>
#include <string.h>

#include "shiro_ip.h"

static const shiro_nat64_route routes[] = {
    {"Finland, Helsinki", "2a01:4f8:c2c:123f:64::/96"},
    {"Finland, Tampere", "2001:67c:2b0:db32::/96"},
    {"Germany, Nuremberg", "2a00:1098:2b::/96"},
    {"Germany, Frankfurt", "2a09:11c0:f1:be00::/96"},
    {"Germany, Anycast", "2001:67c:2960:6464::/96"},
    {"Netherlands", "2a02:898:146:64::/96"},
    {"United Kingdom, London", "2a00:1098:2c:1::/96"},
    {"United States, Fremont", "2602:fc59:b0:64::/96"},
    {"United States, Chicago", "2602:fc59:11:64::/96"},
};

const shiro_nat64_route *shiro_nat64_routes(size_t *count) {
    if (count) *count = sizeof(routes) / sizeof(routes[0]);
    return routes;
}

shiro_status shiro_nat64_parse_prefix(const char *text, size_t text_len, uint8_t out[SHIRO_NAT64_PREFIX_LEN]) {
    uint8_t address[16];
    size_t body_len;
    const char *slash;
    if (!text || !out) return SHIRO_E_ARG;
    if (text_len < 4 || text_len >= 64) return SHIRO_E_MALFORMED;
    slash = memchr(text, '/', text_len);
    if (!slash) return SHIRO_E_MALFORMED;
    body_len = (size_t)(slash - text);
    if (shiro_ipv6_parse(text, body_len, address) != SHIRO_OK) return SHIRO_E_MALFORMED;
    if (text_len - body_len != 3 || memcmp(slash, "/96", 3) != 0) return SHIRO_E_MALFORMED;
    if (address[12] || address[13] || address[14] || address[15]) return SHIRO_E_MALFORMED;
    if (address[0] == 0xff) return SHIRO_E_MALFORMED;
    if (address[0] == 0xfe && (address[1] & 0xc0) == 0x80) return SHIRO_E_MALFORMED;
    {
        size_t i;
        int all_zero = 1;
        for (i = 0; i < 16; ++i) if (address[i]) { all_zero = 0; break; }
        if (all_zero) return SHIRO_E_MALFORMED;
    }
    memcpy(out, address, 12);
    return SHIRO_OK;
}

int shiro_nat64_format_prefix(const uint8_t prefix[SHIRO_NAT64_PREFIX_LEN], char *out, size_t cap) {
    uint8_t address[16];
    if (!prefix || !out || cap < 8) return -1;
    memset(address, 0, sizeof(address));
    memcpy(address, prefix, 12);
    if (shiro_ip_format(address, 16, out, cap) != 0) return -1;
    if (strlen(out) + 4 > cap) return -1;
    strcat(out, "/96");
    return 0;
}

void shiro_nat64_synthesize(const uint8_t prefix[SHIRO_NAT64_PREFIX_LEN], const uint8_t ipv4[4], uint8_t out[16]) {
    memcpy(out, prefix, 12);
    memcpy(out + 12, ipv4, 4);
}

const char *shiro_nat64_label_for(const uint8_t prefix[SHIRO_NAT64_PREFIX_LEN]) {
    size_t i, count = sizeof(routes) / sizeof(routes[0]);
    for (i = 0; i < count; ++i) {
        uint8_t known[12];
        if (shiro_nat64_parse_prefix(routes[i].prefix, strlen(routes[i].prefix), known) == SHIRO_OK &&
            memcmp(known, prefix, 12) == 0) return routes[i].label;
    }
    return "Custom";
}
