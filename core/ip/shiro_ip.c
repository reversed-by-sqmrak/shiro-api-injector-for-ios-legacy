#include "shiro_ip.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

shiro_status shiro_ipv4_parse(const char *text, size_t text_len, uint8_t out[4]) {
    char buffer[INET_ADDRSTRLEN];
    struct in_addr address;
    if (!text || !out) return SHIRO_E_ARG;
    if (text_len == 0 || text_len >= sizeof(buffer)) return SHIRO_E_MALFORMED;
    memcpy(buffer, text, text_len);
    buffer[text_len] = '\0';
    if (inet_pton(AF_INET, buffer, &address) != 1) return SHIRO_E_MALFORMED;
    memcpy(out, &address, 4);
    return SHIRO_OK;
}

shiro_status shiro_ipv6_parse(const char *text, size_t text_len, uint8_t out[16]) {
    char buffer[INET6_ADDRSTRLEN];
    struct in6_addr address;
    if (!text || !out) return SHIRO_E_ARG;
    if (text_len == 0 || text_len >= sizeof(buffer)) return SHIRO_E_MALFORMED;
    memcpy(buffer, text, text_len);
    buffer[text_len] = '\0';
    if (inet_pton(AF_INET6, buffer, &address) != 1) return SHIRO_E_MALFORMED;
    memcpy(out, &address, 16);
    return SHIRO_OK;
}

shiro_status shiro_ip_parse(const char *text, size_t text_len, uint8_t out[16], uint8_t *out_len) {
    struct in_addr address4;
    struct in6_addr address6;
    char buffer[INET6_ADDRSTRLEN];
    if (!text || !out || !out_len) return SHIRO_E_ARG;
    *out_len = 0;
    if (text_len == 0 || text_len >= sizeof(buffer)) return SHIRO_E_MALFORMED;
    memcpy(buffer, text, text_len);
    buffer[text_len] = '\0';
    if (strchr(buffer, ':')) {
        if (inet_pton(AF_INET6, buffer, &address6) != 1) return SHIRO_E_MALFORMED;
        memcpy(out, &address6, 16);
        *out_len = 16;
        return SHIRO_OK;
    }
    if (inet_pton(AF_INET, buffer, &address4) != 1) return SHIRO_E_MALFORMED;
    memcpy(out, &address4, 4);
    *out_len = 4;
    return SHIRO_OK;
}

int shiro_ip_format(const uint8_t *address, uint8_t address_len, char *out, size_t cap) {
    if (!address || !out || !cap || (address_len != 4 && address_len != 16)) return -1;
    return inet_ntop(address_len == 4 ? AF_INET : AF_INET6, address, out, (socklen_t)cap) ? 0 : -1;
}

shiro_status shiro_ip_trim(const uint8_t *packet, size_t len, size_t *out_len) {
    size_t total;
    if (!packet || !out_len) return SHIRO_E_ARG;
    *out_len = 0;
    if (len < 1) return SHIRO_E_MALFORMED;
    if ((packet[0] >> 4) == 4) {
        size_t header;
        if (len < 20) return SHIRO_E_MALFORMED;
        header = (size_t)(packet[0] & 0x0f) * 4u;
        if (header < 20 || header > len) return SHIRO_E_MALFORMED;
        total = ((size_t)packet[2] << 8) | packet[3];
        if (total < header || total > len || total > SHIRO_IP_MAX_PACKET) return SHIRO_E_MALFORMED;
        *out_len = total;
        return SHIRO_OK;
    }
    if ((packet[0] >> 4) == 6) {
        if (len < 40) return SHIRO_E_MALFORMED;
        total = ((size_t)packet[4] << 8) | packet[5];
        if (total > SHIRO_IP_MAX_PACKET - 40) return SHIRO_E_MALFORMED;
        total += 40;
        if (total > len) return SHIRO_E_MALFORMED;
        *out_len = total;
        return SHIRO_OK;
    }
    return SHIRO_E_MALFORMED;
}

int shiro_ip_version(const uint8_t *packet, size_t len) {
    if (!packet || len < 1) return 0;
    if ((packet[0] >> 4) == 4 && len >= 20) return 4;
    if ((packet[0] >> 4) == 6 && len >= 40) return 6;
    return 0;
}
