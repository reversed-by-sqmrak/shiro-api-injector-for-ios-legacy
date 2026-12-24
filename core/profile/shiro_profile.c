#include "shiro_profile.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shiro_base64.h"
#include "shiro_bytes.h"
#include "shiro_ip.h"
#include "shiro_nat64.h"
#include "shiro_wg.h"

/* a wireguard peer that has no obfuscation fields is still a valid amneziawg
   peer. every parse path ends in validate, so the store cannot keep a record
   that a later connect would have to reject */

static int all_zero(const uint8_t *bytes, size_t len) {
    size_t i;
    uint8_t any = 0;
    for (i = 0; i < len; ++i) any |= bytes[i];
    return any == 0;
}

static int text_equal_ci(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    size_t i;
    if (alen != blen) return 0;
    for (i = 0; i < alen; ++i) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static const char *trim_left(const char *text, const char *end) {
    while (text < end && (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n')) ++text;
    return text;
}

static const char *trim_right(const char *text, const char *end) {
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) --end;
    return end;
}

static int copy_text(char *out, size_t cap, const char *text, size_t len) {
    if (!out || !cap || len >= cap) return -1;
    if (len) memcpy(out, text, len);
    out[len] = '\0';
    return 0;
}

static int copy_cstr(char *out, size_t cap, const char *text) {
    if (!text) return -1;
    return copy_text(out, cap, text, strlen(text));
}

static int parse_uint32(const char *text, size_t len, uint32_t *out) {
    uint64_t value = 0;
    size_t i = 0;
    int base = 10;
    if (!text || !out || len == 0) return -1;
    if (len > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        i = 2;
    }
    if (i == len) return -1;
    for (; i < len; ++i) {
        unsigned digit;
        char c = text[i];
        if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A' + 10);
        else return -1;
        value = value * (uint64_t)base + digit;
        if (value > UINT32_MAX) return -1;
    }
    *out = (uint32_t)value;
    return 0;
}

static int parse_uint16(const char *text, size_t len, uint16_t *out) {
    uint32_t value;
    if (parse_uint32(text, len, &value) != 0 || value > UINT16_MAX) return -1;
    *out = (uint16_t)value;
    return 0;
}

static int decode_base64_exact(const char *text, size_t len, uint8_t *out, size_t out_len) {
    uint8_t buffer[128];
    size_t got = 0;
    if (!text || !out || out_len > sizeof(buffer)) return -1;
    if (shiro_base64_decode(text, len, buffer, sizeof(buffer), &got) != SHIRO_OK || got != out_len) {
        memset(buffer, 0, sizeof(buffer));
        return -1;
    }
    memcpy(out, buffer, out_len);
    memset(buffer, 0, sizeof(buffer));
    return 0;
}

static int decode_key32(const char *text, size_t len, uint8_t out[32]) {
    return decode_base64_exact(text, len, out, 32);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *text, size_t len, uint8_t *out, size_t out_len) {
    size_t i;
    if (len != out_len * 2) return -1;
    for (i = 0; i < out_len; ++i) {
        int high = hex_nibble(text[i * 2]), low = hex_nibble(text[i * 2 + 1]);
        if (high < 0 || low < 0) return -1;
        out[i] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static int host_valid(const char *host) {
    size_t i, len;
    if (!host) return 0;
    len = strlen(host);
    if (len == 0 || len >= SHIRO_PROFILE_HOST_MAX) return 0;
    for (i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)host[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_' || c == ':')) return 0;
    }
    return 1;
}

static int name_valid(const char *name) {
    size_t i, len;
    if (!name) return 0;
    len = strlen(name);
    if (len == 0 || len >= SHIRO_PROFILE_NAME_MAX) return 0;
    for (i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

shiro_status shiro_profile_name_set(shiro_profile *profile, const char *name) {
    const char *start, *end;
    if (!profile || !name) return SHIRO_E_ARG;
    start = trim_left(name, name + strlen(name));
    end = trim_right(start, name + strlen(name));
    if ((size_t)(end - start) >= SHIRO_PROFILE_NAME_MAX) return SHIRO_E_LIMIT;
    if (copy_text(profile->name, sizeof(profile->name), start, (size_t)(end - start)) != 0) return SHIRO_E_LIMIT;
    return name_valid(profile->name) ? SHIRO_OK : SHIRO_E_MALFORMED;
}

/* the same grammar shiro_wg_signature_render accepts. checking the length here
   keeps a valid profile from failing only when the handshake is about to start */
static shiro_status signature_check(const char *text) {
    const char *p = text;
    size_t total = 0;
    if (!text) return SHIRO_E_ARG;
    for (;;) {
        char kind;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        if (*p != '<') return SHIRO_E_MALFORMED;
        ++p;
        while (*p == ' ') ++p;
        kind = (char)tolower((unsigned char)*p);
        if (kind == 'b') {
            ++p;
            while (*p == ' ') ++p;
            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
            while (hex_nibble(p[0]) >= 0) {
                if (hex_nibble(p[1]) < 0) return SHIRO_E_MALFORMED;
                if (total >= SHIRO_PROFILE_SIGNATURE_BYTES_MAX) return SHIRO_E_LIMIT;
                total += 1;
                p += 2;
            }
        } else if (kind == 'r') {
            uint32_t count = 0;
            ++p;
            while (*p == ' ') ++p;
            if (*p < '0' || *p > '9') return SHIRO_E_MALFORMED;
            while (*p >= '0' && *p <= '9') {
                count = count * 10u + (uint32_t)(*p - '0');
                if (count > SHIRO_WG_MAX_PREFIX) return SHIRO_E_LIMIT;
                ++p;
            }
            if (count == 0) return SHIRO_E_MALFORMED;
            if (total + count > SHIRO_PROFILE_SIGNATURE_BYTES_MAX) return SHIRO_E_LIMIT;
            total += count;
        } else if (kind == 't' || kind == 'c') {
            if (total + 4 > SHIRO_PROFILE_SIGNATURE_BYTES_MAX) return SHIRO_E_LIMIT;
            total += 4;
            ++p;
        } else {
            return SHIRO_E_MALFORMED;
        }
        while (*p == ' ') ++p;
        if (*p != '>') return SHIRO_E_MALFORMED;
        ++p;
    }
    if (total == 0) return SHIRO_E_MALFORMED;
    return SHIRO_OK;
}

/* ---------- wireguard .conf ---------- */

typedef struct conf_state {
    shiro_profile *profile;
    int section; /* 0 none, 1 interface, 2 peer */
    int interface_count, peer_count;
    int have_private, have_public, have_endpoint, have_addresses, have_dns, have_mtu;
    int have_jc, have_jmin, have_jmax, have_s1, have_s2;
    int have_h1, have_h2, have_h3, have_h4;
    int have_signature[SHIRO_PROFILE_SIGNATURES];
} conf_state;

static shiro_status add_address(shiro_profile *p, const char *token, size_t len, int expected_len, int *added) {
    uint8_t address[16];
    uint8_t address_len = 0;
    const char *slash = memchr(token, '/', len);
    size_t body = slash ? (size_t)(slash - token) : len;
    unsigned prefix = slash ? 0 : 0;
    if (slash) {
        const char *q = slash + 1;
        const char *end = token + len;
        if (q == end) return SHIRO_E_MALFORMED;
        while (q < end && *q >= '0' && *q <= '9') {
            prefix = prefix * 10u + (unsigned)(*q - '0');
            if (prefix > 128u) return SHIRO_E_MALFORMED;
            ++q;
        }
        if (q != end) return SHIRO_E_MALFORMED;
    }
    if (shiro_ip_parse(token, body, address, &address_len) != SHIRO_OK) return SHIRO_E_MALFORMED;
    if (expected_len && expected_len != address_len) return SHIRO_E_MALFORMED;
    if (slash && prefix > (address_len == 4 ? 32u : 128u)) return SHIRO_E_MALFORMED;
    if (address_len == 4) {
        size_t i;
        if (p->address4_count >= SHIRO_PROFILE_ADDRESSES_MAX) return SHIRO_E_LIMIT;
        for (i = 0; i < p->address4_count; ++i) if (memcmp(p->address4[i], address, 4) == 0) return SHIRO_E_MALFORMED;
        memcpy(p->address4[p->address4_count++], address, 4);
    } else {
        size_t i;
        if (p->address6_count >= SHIRO_PROFILE_ADDRESSES_MAX) return SHIRO_E_LIMIT;
        for (i = 0; i < p->address6_count; ++i) if (memcmp(p->address6[i], address, 16) == 0) return SHIRO_E_MALFORMED;
        memcpy(p->address6[p->address6_count++], address, 16);
    }
    if (added) *added = 1;
    return SHIRO_OK;
}

static shiro_status add_dns(shiro_profile *p, const char *token, size_t len) {
    uint8_t address[16];
    uint8_t address_len = 0;
    size_t i;
    char text[64];
    if (shiro_ip_parse(token, len, address, &address_len) != SHIRO_OK) return SHIRO_E_MALFORMED;
    if (p->dns_count >= SHIRO_PROFILE_DNS_MAX) return SHIRO_E_LIMIT;
    if (len >= sizeof(text)) return SHIRO_E_LIMIT;
    memcpy(text, token, len);
    text[len] = '\0';
    for (i = 0; i < p->dns_count; ++i) if (strcmp(p->dns[i], text) == 0) return SHIRO_E_MALFORMED;
    memcpy(p->dns[p->dns_count++], text, len + 1);
    return SHIRO_OK;
}

static shiro_status parse_endpoint_value(conf_state *c, const char *value, size_t len) {
    const char *colon = NULL;
    size_t host_len;
    uint16_t port = 51820;
    if (len == 0) return SHIRO_E_MALFORMED;
    if (value[0] == '[') {
        const char *close = memchr(value, ']', len);
        if (!close) return SHIRO_E_MALFORMED;
        host_len = (size_t)(close - value - 1);
        if (close + 1 < value + len) {
            const char *p;
            uint32_t numeric = 0;
            if (close[1] != ':') return SHIRO_E_MALFORMED;
            p = close + 2;
            while (p < value + len && *p >= '0' && *p <= '9') {
                numeric = numeric * 10u + (uint32_t)(*p - '0');
                if (numeric > 65535u) return SHIRO_E_MALFORMED;
                ++p;
            }
            if (p != value + len || numeric == 0) return SHIRO_E_MALFORMED;
            port = (uint16_t)numeric;
        }
        if (host_len == 0 || host_len >= sizeof(c->profile->endpoint_host)) return SHIRO_E_MALFORMED;
        if (copy_text(c->profile->endpoint_host, sizeof(c->profile->endpoint_host), value + 1, host_len) != 0) return SHIRO_E_LIMIT;
    } else {
        colon = memchr(value, ':', len);
        if (colon && memchr(colon + 1, ':', len - (size_t)(colon - value) - 1)) return SHIRO_E_MALFORMED;
        host_len = colon ? (size_t)(colon - value) : len;
        if (host_len == 0) return SHIRO_E_MALFORMED;
        if (copy_text(c->profile->endpoint_host, sizeof(c->profile->endpoint_host), value, host_len) != 0) return SHIRO_E_LIMIT;
        if (colon) {
            uint32_t numeric = 0;
            const char *p = colon + 1;
            if (p == value + len) return SHIRO_E_MALFORMED;
            while (p < value + len && *p >= '0' && *p <= '9') {
                numeric = numeric * 10u + (uint32_t)(*p - '0');
                if (numeric > 65535u) return SHIRO_E_MALFORMED;
                ++p;
            }
            if (p != value + len || numeric == 0) return SHIRO_E_MALFORMED;
            port = (uint16_t)numeric;
        }
    }
    c->profile->endpoint_ports[0] = port;
    c->profile->endpoint_port_count = 1;
    return SHIRO_OK;
}

static shiro_status parse_comma_list(conf_state *c, const char *value, size_t len, int kind) {
    const char *p = value, *end = value + len;
    int count = 0;
    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        const char *item_end = comma ? comma : end;
        const char *item = trim_left(p, item_end);
        const char *item_end_trimmed = trim_right(item, item_end);
        if (item < item_end_trimmed) {
            shiro_status status;
            if (kind == 0) status = add_address(c->profile, item, (size_t)(item_end_trimmed - item), 0, NULL);
            else if (kind == 1) status = add_dns(c->profile, item, (size_t)(item_end_trimmed - item));
            else {
                uint8_t address[16];
                uint8_t address_len = 0;
                const char *slash = memchr(item, '/', (size_t)(item_end_trimmed - item));
                size_t body = slash ? (size_t)(slash - item) : (size_t)(item_end_trimmed - item);
                status = shiro_ip_parse(item, body, address, &address_len);
                if (status == SHIRO_OK && slash) {
                    size_t position = (size_t)(slash - item) + 1;
                    size_t limit = (size_t)(item_end_trimmed - item);
                    unsigned prefix = 0;
                    if (position == limit) status = SHIRO_E_MALFORMED;
                    while (status == SHIRO_OK && position < limit) {
                        char digit = item[position++];
                        if (digit < '0' || digit > '9') { status = SHIRO_E_MALFORMED; break; }
                        prefix = prefix * 10u + (unsigned)(digit - '0');
                        if (prefix > (address_len == 4 ? 32u : 128u)) status = SHIRO_E_MALFORMED;
                    }
                }
            }
            if (status != SHIRO_OK) return status;
            ++count;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return count ? SHIRO_OK : SHIRO_E_MALFORMED;
}

static shiro_status set_optional_u32(int *seen, const char *value, size_t len, uint32_t max, uint32_t *out) {
    uint32_t parsed;
    if (*seen) return SHIRO_E_MALFORMED;
    if (parse_uint32(value, len, &parsed) != 0 || parsed > max) return SHIRO_E_MALFORMED;
    *seen = 1;
    *out = parsed;
    return SHIRO_OK;
}

static shiro_status parse_conf_line(conf_state *c, const char *line, size_t len) {
    const char *start = line, *end = line + len;
    const char *eq;
    const char *key, *key_end, *value, *value_end;
    shiro_profile *p = c->profile;

    while (end > start && (end[-1] == '\r' || end[-1] == '\n')) --end;
    start = trim_left(start, end);
    end = trim_right(start, end);
    if (start == end) return SHIRO_OK;
    if (*start == '#' || *start == ';') return SHIRO_OK;
    {
        const char *hash = memchr(start, '#', (size_t)(end - start));
        if (hash) end = trim_right(start, hash);
    }
    if (start == end) return SHIRO_OK;
    if (*start == '[' && end[-1] == ']') {
        const char *name = start + 1;
        size_t name_len = (size_t)(end - name - 1);
        if (text_equal_ci(name, name_len, "interface")) {
            ++c->interface_count;
            if (c->interface_count != 1 || c->peer_count) return SHIRO_E_MALFORMED;
            c->section = 1;
        } else if (text_equal_ci(name, name_len, "peer")) {
            ++c->peer_count;
            if (c->peer_count != 1) return SHIRO_E_MALFORMED;
            c->section = 2;
        } else {
            return SHIRO_E_UNSUPPORTED;
        }
        return SHIRO_OK;
    }
    if (c->section == 0) return SHIRO_E_MALFORMED;
    eq = memchr(start, '=', (size_t)(end - start));
    if (!eq) return SHIRO_E_MALFORMED;
    key = trim_left(start, eq);
    key_end = trim_right(key, eq);
    value = trim_left(eq + 1, end);
    value_end = trim_right(value, end);
    if (key == key_end) return SHIRO_E_MALFORMED;

    if (c->section == 1) {
        if (text_equal_ci(key, (size_t)(key_end - key), "PrivateKey")) {
            if (c->have_private || decode_key32(value, (size_t)(value_end - value), p->private_key) != 0) return SHIRO_E_MALFORMED;
            c->have_private = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "Address")) {
            if (parse_comma_list(c, value, (size_t)(value_end - value), 0) != SHIRO_OK) return SHIRO_E_MALFORMED;
            c->have_addresses = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "DNS")) {
            if (parse_comma_list(c, value, (size_t)(value_end - value), 1) != SHIRO_OK) return SHIRO_E_MALFORMED;
            c->have_dns = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "MTU")) {
            uint16_t mtu;
            if (c->have_mtu || parse_uint16(value, (size_t)(value_end - value), &mtu) != 0) return SHIRO_E_MALFORMED;
            p->mtu = mtu;
            c->have_mtu = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "Jc")) {
            uint32_t v;
            if (set_optional_u32(&c->have_jc, value, (size_t)(value_end - value), 32, &v) != SHIRO_OK) return SHIRO_E_MALFORMED;
            p->jc = (uint16_t)v;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "Jmin")) {
            uint32_t v;
            if (set_optional_u32(&c->have_jmin, value, (size_t)(value_end - value), 1400, &v) != SHIRO_OK) return SHIRO_E_MALFORMED;
            p->jmin = (uint16_t)v;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "Jmax")) {
            uint32_t v;
            if (set_optional_u32(&c->have_jmax, value, (size_t)(value_end - value), 1400, &v) != SHIRO_OK) return SHIRO_E_MALFORMED;
            p->jmax = (uint16_t)v;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "S1")) {
            uint32_t v;
            if (set_optional_u32(&c->have_s1, value, (size_t)(value_end - value), 1024, &v) != SHIRO_OK) return SHIRO_E_MALFORMED;
            p->s1 = (uint16_t)v;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "S2")) {
            uint32_t v;
            if (set_optional_u32(&c->have_s2, value, (size_t)(value_end - value), 1024, &v) != SHIRO_OK) return SHIRO_E_MALFORMED;
            p->s2 = (uint16_t)v;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "H1") ||
                   text_equal_ci(key, (size_t)(key_end - key), "H2") ||
                   text_equal_ci(key, (size_t)(key_end - key), "H3") ||
                   text_equal_ci(key, (size_t)(key_end - key), "H4")) {
            uint32_t v;
            int *seen = key[1] == '1' ? &c->have_h1 : key[1] == '2' ? &c->have_h2 : key[1] == '3' ? &c->have_h3 : &c->have_h4;
            uint32_t *target = key[1] == '1' ? &p->h1 : key[1] == '2' ? &p->h2 : key[1] == '3' ? &p->h3 : &p->h4;
            if (*seen || parse_uint32(value, (size_t)(value_end - value), &v) != 0) return SHIRO_E_MALFORMED;
            *seen = 1;
            *target = v;
        } else if (key_end - key == 2 && (key[0] == 'I' || key[0] == 'i') && key[1] >= '1' && key[1] <= '5') {
            int index = key[1] - '1';
            shiro_status status;
            if (c->have_signature[index]) return SHIRO_E_MALFORMED;
            if ((size_t)(value_end - value) >= SHIRO_PROFILE_SIGNATURE_TEXT_MAX) return SHIRO_E_LIMIT;
            if (copy_text(p->signatures[index], sizeof(p->signatures[index]), value, (size_t)(value_end - value)) != 0) return SHIRO_E_LIMIT;
            status = signature_check(p->signatures[index]);
            if (status != SHIRO_OK) return status;
            c->have_signature[index] = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "ListenPort")) {
            uint16_t ignored;
            if (parse_uint16(value, (size_t)(value_end - value), &ignored) != 0) return SHIRO_E_MALFORMED;
        } else {
            return SHIRO_E_UNSUPPORTED;
        }
    } else {
        if (text_equal_ci(key, (size_t)(key_end - key), "PublicKey")) {
            if (c->have_public || decode_key32(value, (size_t)(value_end - value), p->peer_public) != 0) return SHIRO_E_MALFORMED;
            c->have_public = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "PresharedKey")) {
            if (value == value_end) {
                p->has_preshared = 0;
            } else {
                if (p->has_preshared || decode_key32(value, (size_t)(value_end - value), p->preshared) != 0) return SHIRO_E_MALFORMED;
                p->has_preshared = 1;
            }
        } else if (text_equal_ci(key, (size_t)(key_end - key), "Endpoint")) {
            if (c->have_endpoint || parse_endpoint_value(c, value, (size_t)(value_end - value)) != SHIRO_OK) return SHIRO_E_MALFORMED;
            c->have_endpoint = 1;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "AllowedIPs")) {
            if (parse_comma_list(c, value, (size_t)(value_end - value), 2) != SHIRO_OK) return SHIRO_E_MALFORMED;
        } else if (text_equal_ci(key, (size_t)(key_end - key), "PersistentKeepalive")) {
            uint16_t ignored;
            if (parse_uint16(value, (size_t)(value_end - value), &ignored) != 0) return SHIRO_E_MALFORMED;
        } else {
            return SHIRO_E_UNSUPPORTED;
        }
    }
    return SHIRO_OK;
}

shiro_status shiro_profile_from_conf(const char *text, size_t text_len, const char *name, shiro_profile *out) {
    conf_state state;
    shiro_status status = SHIRO_OK;
    size_t offset = 0;
    if (!text || !out) return SHIRO_E_ARG;
    if (text_len == 0 || text_len > SHIRO_PROFILE_CONF_MAX) return text_len > SHIRO_PROFILE_CONF_MAX ? SHIRO_E_LIMIT : SHIRO_E_MALFORMED;
    memset(out, 0, sizeof(*out));
    out->kind = SHIRO_PROFILE_WIREGUARD;
    out->mtu = 1280;
    memset(&state, 0, sizeof(state));
    state.profile = out;
    if ((unsigned char)text[0] == 0xef && text_len >= 3 &&
        (unsigned char)text[1] == 0xbb && (unsigned char)text[2] == 0xbf) offset = 3;
    while (offset < text_len) {
        const char *line = text + offset;
        const char *newline = memchr(line, '\n', text_len - offset);
        size_t len = newline ? (size_t)(newline - line) : text_len - offset;
        status = parse_conf_line(&state, line, len);
        if (status != SHIRO_OK) break;
        if (!newline) break;
        offset += len + 1;
    }
    if (status == SHIRO_OK) {
        if (state.interface_count != 1 || state.peer_count != 1 ||
            !state.have_private || !state.have_public || !state.have_endpoint ||
            !state.have_addresses || out->address4_count + out->address6_count == 0)
            status = SHIRO_E_MALFORMED;
    }
    if (status == SHIRO_OK) {
        if (name && *name) status = shiro_profile_name_set(out, name);
        else {
            const char *derived = out->endpoint_host[0] ? out->endpoint_host : "Imported";
            status = shiro_profile_name_set(out, derived);
        }
    }
    if (status == SHIRO_OK) status = shiro_profile_validate(out);
    if (status != SHIRO_OK) memset(out, 0, sizeof(*out));
    return status;
}

/* ---------- native profile json ---------- */

static shiro_status json_string(const shiro_json *object, const char *key, char *out, size_t cap, int required, int *present) {
    const shiro_json *node = shiro_json_get(object, key);
    const char *text;
    size_t len = 0;
    if (present) *present = 0;
    if (!node) return required ? SHIRO_E_MALFORMED : SHIRO_OK;
    if (shiro_json_kind(node) != SHIRO_JSON_STRING) return SHIRO_E_MALFORMED;
    text = shiro_json_string(node, &len);
    if (!text || len >= cap) return SHIRO_E_LIMIT;
    if (copy_text(out, cap, text, len) != 0) return SHIRO_E_LIMIT;
    if (present) *present = 1;
    return SHIRO_OK;
}

static shiro_status json_uint(const shiro_json *object, const char *key, uint32_t min, uint32_t max, uint32_t *out, int *present) {
    const shiro_json *node = shiro_json_get(object, key);
    int64_t value = 0;
    if (present) *present = 0;
    if (!node) return SHIRO_OK;
    if (shiro_json_int(node, &value) != SHIRO_OK || value < (int64_t)min || value > (int64_t)max) return SHIRO_E_MALFORMED;
    *out = (uint32_t)value;
    if (present) *present = 1;
    return SHIRO_OK;
}

static shiro_status json_bool(const shiro_json *object, const char *key, int *out) {
    const shiro_json *node = shiro_json_get(object, key);
    int value = 0;
    if (!node) return SHIRO_OK;
    if (shiro_json_bool(node, &value) != SHIRO_OK) return SHIRO_E_MALFORMED;
    *out = value;
    return SHIRO_OK;
}

static shiro_status json_keys32(const shiro_json *object, const char *key, uint8_t out[32], int *present) {
    const shiro_json *node = shiro_json_get(object, key);
    const char *text;
    size_t len = 0;
    if (present) *present = 0;
    if (!node) return SHIRO_OK;
    if (shiro_json_kind(node) != SHIRO_JSON_STRING) return SHIRO_E_MALFORMED;
    text = shiro_json_string(node, &len);
    if (!text || decode_key32(text, len, out) != 0) return SHIRO_E_MALFORMED;
    if (present) *present = 1;
    return SHIRO_OK;
}

static shiro_status json_ports(const shiro_json *object, shiro_profile *profile) {
    const shiro_json *node = shiro_json_get(object, "ports");
    const shiro_json *item;
    if (!node) {
        uint32_t port = 0;
        int present = 0;
        shiro_status status = json_uint(object, "port", 1, 65535, &port, &present);
        if (status != SHIRO_OK) return status;
        if (present) {
            profile->endpoint_ports[0] = (uint16_t)port;
            profile->endpoint_port_count = 1;
        }
        return SHIRO_OK;
    }
    if (shiro_json_kind(node) != SHIRO_JSON_ARRAY) return SHIRO_E_MALFORMED;
    for (item = shiro_json_first(node); item; item = shiro_json_next(item)) {
        int64_t value = 0;
        if (shiro_json_int(item, &value) != SHIRO_OK || value < 1 || value > 65535) return SHIRO_E_MALFORMED;
        if (profile->endpoint_port_count >= SHIRO_PROFILE_PORTS_MAX) return SHIRO_E_LIMIT;
        profile->endpoint_ports[profile->endpoint_port_count++] = (uint16_t)value;
    }
    return SHIRO_OK;
}

static shiro_status json_string_list(const shiro_json *object, const char *key, shiro_profile *profile, int kind, int address_len) {
    const shiro_json *node = shiro_json_get(object, key);
    const shiro_json *item;
    if (!node) return SHIRO_OK;
    if (shiro_json_kind(node) != SHIRO_JSON_ARRAY) return SHIRO_E_MALFORMED;
    for (item = shiro_json_first(node); item; item = shiro_json_next(item)) {
        const char *text;
        size_t len = 0;
        if (shiro_json_kind(item) != SHIRO_JSON_STRING) return SHIRO_E_MALFORMED;
        text = shiro_json_string(item, &len);
        if (!text) return SHIRO_E_MALFORMED;
        if (kind == 0) {
            shiro_status status = add_address(profile, text, len, address_len, NULL);
            if (status != SHIRO_OK) return status;
        } else if (kind == 1) {
            shiro_status status = add_dns(profile, text, len);
            if (status != SHIRO_OK) return status;
        }
    }
    return SHIRO_OK;
}

static shiro_status json_nat64(const shiro_json *root, shiro_profile *profile) {
    const shiro_json *node = shiro_json_get(root, "nat64");
    const shiro_json *prefix;
    const char *text;
    size_t len = 0;
    if (!node) return SHIRO_OK;
    if (shiro_json_kind(node) != SHIRO_JSON_OBJECT) return SHIRO_E_MALFORMED;
    prefix = shiro_json_get(node, "prefix");
    if (!prefix || shiro_json_kind(prefix) != SHIRO_JSON_STRING) return SHIRO_E_MALFORMED;
    text = shiro_json_string(prefix, &len);
    if (!text || shiro_nat64_parse_prefix(text, len, profile->nat64_prefix) != SHIRO_OK) return SHIRO_E_MALFORMED;
    profile->has_nat64 = 1;
    copy_cstr(profile->nat64_label, sizeof(profile->nat64_label), shiro_nat64_label_for(profile->nat64_prefix));
    return SHIRO_OK;
}

static shiro_status json_amnezia(const shiro_json *root, shiro_profile *profile) {
    const shiro_json *node = shiro_json_get(root, "amnezia");
    uint32_t value = 0;
    int present = 0;
    shiro_status status;
    if (!node) return SHIRO_OK;
    if (shiro_json_kind(node) != SHIRO_JSON_OBJECT) return SHIRO_E_MALFORMED;
    status = json_uint(node, "jc", 0, 32, &value, &present);
    if (status != SHIRO_OK) return status;
    if (present) profile->jc = (uint16_t)value;
    status = json_uint(node, "jmin", 0, 1400, &value, &present);
    if (status != SHIRO_OK) return status;
    if (present) profile->jmin = (uint16_t)value;
    status = json_uint(node, "jmax", 0, 1400, &value, &present);
    if (status != SHIRO_OK) return status;
    if (present) profile->jmax = (uint16_t)value;
    status = json_uint(node, "s1", 0, 1024, &value, &present);
    if (status != SHIRO_OK) return status;
    if (present) profile->s1 = (uint16_t)value;
    status = json_uint(node, "s2", 0, 1024, &value, &present);
    if (status != SHIRO_OK) return status;
    if (present) profile->s2 = (uint16_t)value;
    {
        static const char *const names[4] = {"h1", "h2", "h3", "h4"};
        uint32_t *targets[4] = {&profile->h1, &profile->h2, &profile->h3, &profile->h4};
        size_t i;
        for (i = 0; i < 4; ++i) {
            uint32_t h = 0;
            status = json_uint(node, names[i], 0, UINT32_MAX, &h, &present);
            if (status != SHIRO_OK) return status;
            if (present) *targets[i] = h;
        }
    }
    {
        size_t i;
        for (i = 0; i < SHIRO_PROFILE_SIGNATURES; ++i) {
            char key[4] = {'i', (char)('1' + i), '\0', '\0'};
            shiro_status read = json_string(node, key, profile->signatures[i], sizeof(profile->signatures[i]), 0, &present);
            if (read != SHIRO_OK) return read;
            if (present) {
                read = signature_check(profile->signatures[i]);
                if (read != SHIRO_OK) return read;
            }
        }
    }
    return SHIRO_OK;
}

static shiro_status json_masque(const shiro_json *root, shiro_profile *profile) {
    const shiro_json *node = shiro_json_get(root, "masque");
    const shiro_json *key;
    const char *text;
    size_t len = 0;
    int present = 0;
    shiro_status status;
    if (!node) return SHIRO_E_MALFORMED;
    if (shiro_json_kind(node) != SHIRO_JSON_OBJECT) return SHIRO_E_MALFORMED;
    status = json_string(node, "server_name", profile->server_name, sizeof(profile->server_name), 1, &present);
    if (status != SHIRO_OK) return status;
    status = json_string(node, "authority", profile->authority, sizeof(profile->authority), 1, &present);
    if (status != SHIRO_OK) return status;
    status = json_string(node, "path", profile->path, sizeof(profile->path), 1, &present);
    if (status != SHIRO_OK) return status;
    status = json_string(node, "device_id", profile->device_id, sizeof(profile->device_id), 0, &present);
    if (status != SHIRO_OK) return status;
    status = json_string(node, "token", profile->token, sizeof(profile->token), 0, &present);
    if (status != SHIRO_OK) return status;
    status = json_string(node, "peer_public_key", profile->peer_pem, sizeof(profile->peer_pem), 1, &present);
    if (status != SHIRO_OK) return status;
    key = shiro_json_get(node, "private_key");
    if (!key || shiro_json_kind(key) != SHIRO_JSON_STRING) return SHIRO_E_MALFORMED;
    text = shiro_json_string(key, &len);
    if (!text || len == 0 || len >= sizeof(profile->ec_private) * 2) return SHIRO_E_LIMIT;
    {
        uint8_t decoded[SHIRO_PROFILE_EC_KEY_MAX];
        size_t got = 0;
        if (shiro_base64_decode(text, len, decoded, sizeof(decoded), &got) != SHIRO_OK || got == 0) return SHIRO_E_MALFORMED;
        memcpy(profile->ec_private, decoded, got);
        profile->ec_private_len = got;
        shiro_wipe(decoded, sizeof(decoded));
    }
    return SHIRO_OK;
}

shiro_status shiro_profile_from_json_node(const shiro_json *node, shiro_profile *out) {
    const shiro_json *type_node;
    const char *type;
    size_t type_len = 0;
    char name[SHIRO_PROFILE_NAME_MAX];
    uint32_t id = 0;
    int present = 0;
    shiro_status status;
    if (!node || !out) return SHIRO_E_ARG;
    if (shiro_json_kind(node) != SHIRO_JSON_OBJECT) return SHIRO_E_MALFORMED;
    memset(out, 0, sizeof(*out));
    out->mtu = 1280;
    name[0] = '\0';
    status = json_string(node, "name", name, sizeof(name), 0, &present);
    if (status != SHIRO_OK) goto fail;
    status = json_uint(node, "id", 0, UINT32_MAX, &id, &present);
    if (status != SHIRO_OK) goto fail;
    out->id = id;
    type_node = shiro_json_get(node, "type");
    if (!type_node || shiro_json_kind(type_node) != SHIRO_JSON_STRING) { status = SHIRO_E_MALFORMED; goto fail; }
    type = shiro_json_string(type_node, &type_len);
    if (!type) { status = SHIRO_E_MALFORMED; goto fail; }
    if (text_equal_ci(type, type_len, "masque")) out->kind = SHIRO_PROFILE_MASQUE;
    else if (text_equal_ci(type, type_len, "wireguard") || text_equal_ci(type, type_len, "amneziawg")) out->kind = SHIRO_PROFILE_WIREGUARD;
    else { status = SHIRO_E_UNSUPPORTED; goto fail; }
    status = json_bool(node, "warp", &out->is_warp);
    if (status != SHIRO_OK) goto fail;
    status = json_string(node, "endpoint", out->endpoint_host, sizeof(out->endpoint_host), 1, &present);
    if (status != SHIRO_OK) goto fail;
    status = json_ports(node, out);
    if (status != SHIRO_OK) goto fail;
    status = json_string_list(node, "ipv4", out, 0, 4);
    if (status != SHIRO_OK) goto fail;
    status = json_string_list(node, "ipv6", out, 0, 16);
    if (status != SHIRO_OK) goto fail;
    status = json_string_list(node, "dns", out, 1, 0);
    if (status != SHIRO_OK) goto fail;
    {
        uint32_t mtu = 0;
        status = json_uint(node, "mtu", 576, 1500, &mtu, &present);
        if (status != SHIRO_OK) goto fail;
        if (present) out->mtu = (uint16_t)mtu;
    }
    status = json_nat64(node, out);
    if (status != SHIRO_OK) goto fail;
    if (out->kind == SHIRO_PROFILE_WIREGUARD) {
        static const char *const signature_names[SHIRO_PROFILE_SIGNATURES] = {"i1", "i2", "i3", "i4", "i5"};
        int have_private = 0, have_public = 0;
        size_t i;
        status = json_keys32(node, "private_key", out->private_key, &have_private);
        if (status != SHIRO_OK) goto fail;
        status = json_keys32(node, "peer_public_key", out->peer_public, &have_public);
        if (status != SHIRO_OK) goto fail;
        if (!have_private || !have_public) { status = SHIRO_E_MALFORMED; goto fail; }
        status = json_keys32(node, "preshared_key", out->preshared, &present);
        if (status != SHIRO_OK) goto fail;
        out->has_preshared = present;
        {
            const shiro_json *reserved = shiro_json_get(node, "reserved");
            if (reserved) {
                const char *text;
                size_t len = 0;
                if (shiro_json_kind(reserved) != SHIRO_JSON_STRING) { status = SHIRO_E_MALFORMED; goto fail; }
                text = shiro_json_string(reserved, &len);
                if (!text || decode_hex(text, len, out->reserved, 3) != 0) { status = SHIRO_E_MALFORMED; goto fail; }
                out->has_reserved = 1;
            }
        }
        status = json_amnezia(node, out);
        if (status != SHIRO_OK) goto fail;
        for (i = 0; i < SHIRO_PROFILE_SIGNATURES; ++i) {
            const shiro_json *flat = shiro_json_get(node, signature_names[i]);
            if (flat) {
                const char *text;
                size_t len = 0;
                if (shiro_json_kind(flat) != SHIRO_JSON_STRING) { status = SHIRO_E_MALFORMED; goto fail; }
                text = shiro_json_string(flat, &len);
                if (!text || len >= sizeof(out->signatures[i])) { status = SHIRO_E_LIMIT; goto fail; }
                memcpy(out->signatures[i], text, len + 1);
                status = signature_check(out->signatures[i]);
                if (status != SHIRO_OK) goto fail;
            }
        }
    } else {
        status = json_masque(node, out);
        if (status != SHIRO_OK) goto fail;
    }
    if (name[0]) status = shiro_profile_name_set(out, name);
    else status = shiro_profile_name_set(out, "Imported");
    if (status != SHIRO_OK) goto fail;
    status = shiro_profile_validate(out);
    if (status != SHIRO_OK) goto fail;
    return SHIRO_OK;
fail:
    memset(out, 0, sizeof(*out));
    return status;
}

shiro_status shiro_profile_from_json(const char *text, size_t len, shiro_profile *out) {
    shiro_json_doc *doc = NULL;
    shiro_status status;
    if (!text || !out) return SHIRO_E_ARG;
    status = shiro_json_parse(text, len, &doc);
    if (status != SHIRO_OK) return status;
    status = shiro_profile_from_json_node(shiro_json_root(doc), out);
    shiro_json_free(doc);
    return status;
}

static void write_uint_array(shiro_json_out *out, const uint8_t *addresses, size_t count, size_t len) {
    size_t i;
    shiro_json_out_array(out);
    for (i = 0; i < count; ++i) {
        char text[64];
        if (shiro_ip_format(addresses + i * len, (uint8_t)len, text, sizeof(text)) == 0) shiro_json_out_string(out, text);
        else shiro_json_out_string(out, "");
    }
    shiro_json_out_end(out);
}

static void write_text_array(shiro_json_out *out, const char *const *items, size_t count) {
    size_t i;
    shiro_json_out_array(out);
    for (i = 0; i < count; ++i) shiro_json_out_string(out, items[i]);
    shiro_json_out_end(out);
}

void shiro_profile_write_json(shiro_json_out *out, const shiro_profile *profile) {
    char key[1024];
    size_t key_len = 0;
    size_t i;
    int amnezia = 0;
    if (!out || !profile) return;
    shiro_json_out_object(out);
    shiro_json_out_key(out, "id");
    shiro_json_out_int(out, (int64_t)profile->id);
    shiro_json_out_key(out, "name");
    shiro_json_out_string(out, profile->name);
    shiro_json_out_key(out, "type");
    if (profile->kind == SHIRO_PROFILE_MASQUE) shiro_json_out_string(out, "masque");
    else {
        for (i = 0; i < SHIRO_PROFILE_SIGNATURES; ++i) if (profile->signatures[i][0]) amnezia = 1;
        if (profile->jc || profile->jmin || profile->jmax || profile->s1 || profile->s2 ||
            profile->h1 || profile->h2 || profile->h3 || profile->h4) amnezia = 1;
        shiro_json_out_string(out, amnezia ? "amneziawg" : "wireguard");
    }
    shiro_json_out_key(out, "warp");
    shiro_json_out_bool(out, profile->is_warp);
    shiro_json_out_key(out, "endpoint");
    shiro_json_out_string(out, profile->endpoint_host);
    shiro_json_out_key(out, "ports");
    shiro_json_out_array(out);
    for (i = 0; i < profile->endpoint_port_count; ++i) shiro_json_out_int(out, profile->endpoint_ports[i]);
    shiro_json_out_end(out);
    shiro_json_out_key(out, "ipv4");
    write_uint_array(out, (const uint8_t *)profile->address4, profile->address4_count, 4);
    shiro_json_out_key(out, "ipv6");
    write_uint_array(out, (const uint8_t *)profile->address6, profile->address6_count, 16);
    shiro_json_out_key(out, "dns");
    {
        const char *items[SHIRO_PROFILE_DNS_MAX];
        for (i = 0; i < profile->dns_count; ++i) items[i] = profile->dns[i];
        write_text_array(out, items, profile->dns_count);
    }
    shiro_json_out_key(out, "mtu");
    shiro_json_out_int(out, profile->mtu);
    if (profile->kind == SHIRO_PROFILE_WIREGUARD) {
        if (shiro_base64_encode(profile->private_key, 32, key, sizeof(key), &key_len) == SHIRO_OK) {
            shiro_json_out_key(out, "private_key");
            shiro_json_out_string(out, key);
        }
        if (shiro_base64_encode(profile->peer_public, 32, key, sizeof(key), &key_len) == SHIRO_OK) {
            shiro_json_out_key(out, "peer_public_key");
            shiro_json_out_string(out, key);
        }
        if (profile->has_preshared && shiro_base64_encode(profile->preshared, 32, key, sizeof(key), &key_len) == SHIRO_OK) {
            shiro_json_out_key(out, "preshared_key");
            shiro_json_out_string(out, key);
        }
        if (profile->has_reserved) {
            static const char hex[] = "0123456789abcdef";
            char reserved[7];
            for (i = 0; i < 3; ++i) {
                reserved[i * 2] = hex[profile->reserved[i] >> 4];
                reserved[i * 2 + 1] = hex[profile->reserved[i] & 15];
            }
            reserved[6] = '\0';
            shiro_json_out_key(out, "reserved");
            shiro_json_out_string(out, reserved);
        }
        shiro_json_out_key(out, "amnezia");
        shiro_json_out_object(out);
        shiro_json_out_key(out, "jc"); shiro_json_out_int(out, profile->jc);
        shiro_json_out_key(out, "jmin"); shiro_json_out_int(out, profile->jmin);
        shiro_json_out_key(out, "jmax"); shiro_json_out_int(out, profile->jmax);
        shiro_json_out_key(out, "s1"); shiro_json_out_int(out, profile->s1);
        shiro_json_out_key(out, "s2"); shiro_json_out_int(out, profile->s2);
        shiro_json_out_key(out, "h1"); shiro_json_out_int(out, profile->h1);
        shiro_json_out_key(out, "h2"); shiro_json_out_int(out, profile->h2);
        shiro_json_out_key(out, "h3"); shiro_json_out_int(out, profile->h3);
        shiro_json_out_key(out, "h4"); shiro_json_out_int(out, profile->h4);
        for (i = 0; i < SHIRO_PROFILE_SIGNATURES; ++i) {
            if (!profile->signatures[i][0]) continue;
            snprintf(key, sizeof(key), "i%u", (unsigned)(i + 1));
            shiro_json_out_key(out, key);
            shiro_json_out_string(out, profile->signatures[i]);
        }
        shiro_json_out_end(out);
    } else {
        shiro_json_out_key(out, "masque");
        shiro_json_out_object(out);
        shiro_json_out_key(out, "server_name"); shiro_json_out_string(out, profile->server_name);
        shiro_json_out_key(out, "authority"); shiro_json_out_string(out, profile->authority);
        shiro_json_out_key(out, "path"); shiro_json_out_string(out, profile->path);
        if (profile->device_id[0]) { shiro_json_out_key(out, "device_id"); shiro_json_out_string(out, profile->device_id); }
        if (profile->token[0]) { shiro_json_out_key(out, "token"); shiro_json_out_string(out, profile->token); }
        shiro_json_out_key(out, "peer_public_key"); shiro_json_out_string(out, profile->peer_pem);
        if (profile->ec_private_len && shiro_base64_encode(profile->ec_private, profile->ec_private_len, key, sizeof(key), &key_len) == SHIRO_OK) {
            shiro_json_out_key(out, "private_key");
            shiro_json_out_string(out, key);
        }
        shiro_json_out_end(out);
    }
    if (profile->has_nat64) {
        char prefix[64];
        if (shiro_nat64_format_prefix(profile->nat64_prefix, prefix, sizeof(prefix)) == 0) {
            shiro_json_out_key(out, "nat64");
            shiro_json_out_object(out);
            shiro_json_out_key(out, "prefix");
            shiro_json_out_string(out, prefix);
            shiro_json_out_end(out);
        }
    }
    shiro_json_out_end(out);
}

shiro_status shiro_profile_to_json(const shiro_profile *profile, char *out, size_t cap, size_t *len) {
    shiro_json_out writer;
    if (!profile || !out || !cap || !len) return SHIRO_E_ARG;
    shiro_json_out_init(&writer, out, cap);
    shiro_profile_write_json(&writer, profile);
    return shiro_json_out_finish(&writer, len);
}

/* ---------- checks ---------- */

static int has_duplicate(const uint8_t *values, size_t count, size_t len) {
    size_t i, j;
    for (i = 0; i < count; ++i)
        for (j = i + 1; j < count; ++j)
            if (memcmp(values + i * len, values + j * len, len) == 0) return 1;
    return 0;
}

static int has_duplicate_text(char items[][64], size_t count) {
    size_t i, j;
    for (i = 0; i < count; ++i)
        for (j = i + 1; j < count; ++j)
            if (strcmp(items[i], items[j]) == 0) return 1;
    return 0;
}

static int has_duplicate_ports(const shiro_profile *p) {
    size_t i, j;
    for (i = 0; i < p->endpoint_port_count; ++i)
        for (j = i + 1; j < p->endpoint_port_count; ++j)
            if (p->endpoint_ports[i] == p->endpoint_ports[j]) return 1;
    return 0;
}

static int has_control(const char *text) {
    const unsigned char *p = (const unsigned char *)text;
    while (*p) {
        if (*p < 0x20 || *p == 0x7f) return 1;
        ++p;
    }
    return 0;
}

shiro_status shiro_profile_validate_masque(const shiro_profile *p) {
    if (!p) return SHIRO_E_ARG;
    if (p->kind != SHIRO_PROFILE_MASQUE) return SHIRO_E_ARG;
    if (!host_valid(p->server_name) || !host_valid(p->authority)) return SHIRO_E_MALFORMED;
    if (p->path[0] != '/' || has_control(p->path)) return SHIRO_E_MALFORMED;
    if (strlen(p->server_name) >= sizeof(p->server_name) || strlen(p->authority) >= sizeof(p->authority)) return SHIRO_E_MALFORMED;
    if (strlen(p->path) >= sizeof(p->path)) return SHIRO_E_MALFORMED;
    if (p->ec_private_len == 0 || p->ec_private_len >= sizeof(p->ec_private)) return SHIRO_E_MALFORMED;
    if (strstr(p->peer_pem, "-----BEGIN PUBLIC KEY-----") == NULL &&
        strstr(p->peer_pem, "-----BEGIN EC PUBLIC KEY-----") == NULL) return SHIRO_E_MALFORMED;
    if (p->endpoint_port_count != 1) return SHIRO_E_MALFORMED;
    if (p->address4_count + p->address6_count == 0) return SHIRO_E_MALFORMED;
    return SHIRO_OK;
}

shiro_status shiro_profile_validate(const shiro_profile *p) {
    size_t i;
    if (!p) return SHIRO_E_ARG;
    if (!name_valid(p->name)) return SHIRO_E_MALFORMED;
    if (p->kind != SHIRO_PROFILE_WIREGUARD && p->kind != SHIRO_PROFILE_MASQUE) return SHIRO_E_MALFORMED;
    if (!host_valid(p->endpoint_host)) return SHIRO_E_MALFORMED;
    if (p->endpoint_port_count == 0 || p->endpoint_port_count > SHIRO_PROFILE_PORTS_MAX) return SHIRO_E_MALFORMED;
    if (has_duplicate_ports(p)) return SHIRO_E_MALFORMED;
    for (i = 0; i < p->endpoint_port_count; ++i) if (!p->endpoint_ports[i]) return SHIRO_E_MALFORMED;
    if (p->address4_count > SHIRO_PROFILE_ADDRESSES_MAX || p->address6_count > SHIRO_PROFILE_ADDRESSES_MAX) return SHIRO_E_LIMIT;
    if (has_duplicate((const uint8_t *)p->address4, p->address4_count, 4) ||
        has_duplicate((const uint8_t *)p->address6, p->address6_count, 16)) return SHIRO_E_MALFORMED;
    if (p->dns_count > SHIRO_PROFILE_DNS_MAX || has_duplicate_text((char (*)[64])p->dns, p->dns_count)) return SHIRO_E_MALFORMED;
    for (i = 0; i < p->dns_count; ++i) {
        uint8_t address[16];
        uint8_t len = 0;
        if (shiro_ip_parse(p->dns[i], strlen(p->dns[i]), address, &len) != SHIRO_OK) return SHIRO_E_MALFORMED;
    }
    if (p->mtu < 576 || p->mtu > 1500) return SHIRO_E_MALFORMED;
    if (p->address6_count && p->mtu < 1280) return SHIRO_E_MALFORMED;
    if (p->has_nat64) {
        uint8_t address[16];
        uint8_t address_len = 0;
        char prefix[64];
        if (shiro_nat64_format_prefix(p->nat64_prefix, prefix, sizeof(prefix)) != 0 ||
            shiro_nat64_parse_prefix(prefix, strlen(prefix), address) != SHIRO_OK) return SHIRO_E_MALFORMED;
        if (shiro_ip_parse(p->endpoint_host, strlen(p->endpoint_host), address, &address_len) == SHIRO_OK && address_len == 16)
            return SHIRO_E_UNSUPPORTED;
    }
    if (p->kind == SHIRO_PROFILE_WIREGUARD) {
        if (p->endpoint_port_count > SHIRO_PROFILE_PORTS_MAX) return SHIRO_E_LIMIT;
        if (p->address4_count + p->address6_count == 0) return SHIRO_E_MALFORMED;
        if (all_zero(p->private_key, 32) || all_zero(p->peer_public, 32)) return SHIRO_E_MALFORMED;
        if (p->has_preshared && all_zero(p->preshared, 32)) return SHIRO_E_MALFORMED;
        if (p->jc > 32 || p->jmax > 1400 || p->jmin > p->jmax) return SHIRO_E_MALFORMED;
        if (p->s1 > 1024 || p->s2 > 1024) return SHIRO_E_MALFORMED;
        for (i = 0; i < SHIRO_PROFILE_SIGNATURES; ++i) {
            if (p->signatures[i][0] && signature_check(p->signatures[i]) != SHIRO_OK) return SHIRO_E_MALFORMED;
        }
    } else {
        shiro_status status = shiro_profile_validate_masque(p);
        if (status != SHIRO_OK) return status;
    }
    return SHIRO_OK;
}

shiro_status shiro_profile_endpoint_address(const shiro_profile *p, uint16_t port, uint8_t out[16], uint8_t *out_len, int *is_nat64) {
    uint8_t address[16];
    uint8_t address_len = 0;
    (void)port;
    if (!p || !out || !out_len) return SHIRO_E_ARG;
    *out_len = 0;
    if (is_nat64) *is_nat64 = 0;
    if (shiro_ip_parse(p->endpoint_host, strlen(p->endpoint_host), address, &address_len) != SHIRO_OK) return SHIRO_E_NOTFOUND;
    if (p->has_nat64) {
        if (address_len != 4) return SHIRO_E_UNSUPPORTED;
        shiro_nat64_synthesize(p->nat64_prefix, address, out);
        *out_len = 16;
        if (is_nat64) *is_nat64 = 1;
        return SHIRO_OK;
    }
    memcpy(out, address, address_len);
    *out_len = address_len;
    return SHIRO_OK;
}
