#include "shiro_account.h"

#include <string.h>

#include "shiro_base64.h"
#include "shiro_bytes.h"
#include "shiro_ip.h"
#include "shiro_json.h"
#include "shiro_warp.h"

static int copy_string(char *out, size_t cap, const char *text, size_t len) {
    if (!out || !cap || len >= cap) return -1;
    memcpy(out, text, len);
    out[len] = '\0';
    return 0;
}

static int json_string_copy(const shiro_json *object, const char *key, char *out, size_t cap, int required) {
    const shiro_json *node = shiro_json_get(object, key);
    const char *text;
    size_t len = 0;
    if (!out || !cap) return -1;
    out[0] = '\0';
    if (!node) return required ? -1 : 0;
    if (shiro_json_kind(node) != SHIRO_JSON_STRING) return -1;
    text = shiro_json_string(node, &len);
    if (!text || copy_string(out, cap, text, len) != 0) return -1;
    return 0;
}

static int endpoint_from_text(const char *text, size_t len, uint8_t out[16], uint8_t *out_len, uint16_t *port) {
    char host[128];
    size_t host_len = len;
    uint16_t value = 0;
    uint8_t address[16];
    uint8_t address_len = 0;
    if (!text || !len || len >= sizeof(host)) return -1;
    if (text[0] == '[') {
        const char *close = memchr(text, ']', len);
        if (!close) return -1;
        host_len = (size_t)(close - text - 1);
        if (host_len == 0 || host_len >= sizeof(host)) return -1;
        memcpy(host, text + 1, host_len);
        if (close + 1 < text + len) {
            const char *p = close + 2;
            uint32_t n = 0;
            if (close[1] != ':' || p > text + len) return -1;
            while (p < text + len && *p >= '0' && *p <= '9') {
                n = n * 10u + (uint32_t)(*p - '0');
                if (n > 65535u) return -1;
                ++p;
            }
            if (p != text + len || n == 0) return -1;
            value = (uint16_t)n;
        }
    } else {
        const char *colon = memchr(text, ':', len);
        if (colon && memchr(colon + 1, ':', len - (size_t)(colon - text) - 1) == NULL) {
            host_len = (size_t)(colon - text);
            if (host_len >= sizeof(host)) return -1;
            memcpy(host, text, host_len);
            if (colon + 1 < text + len) {
                const char *p = colon + 1;
                uint32_t n = 0;
                while (p < text + len && *p >= '0' && *p <= '9') {
                    n = n * 10u + (uint32_t)(*p - '0');
                    if (n > 65535u) return -1;
                    ++p;
                }
                if (p != text + len || n == 0) return -1;
                value = (uint16_t)n;
            }
        } else {
            memcpy(host, text, len);
        }
    }
    host[host_len] = '\0';
    if (shiro_ip_parse(host, host_len, address, &address_len) != SHIRO_OK) return -1;
    memcpy(out, address, address_len);
    *out_len = address_len;
    if (port) *port = value;
    return 0;
}

shiro_status shiro_account_parse_endpoint(const char *text, size_t len, uint8_t out[16], uint8_t *out_len, uint16_t *port) {
    uint8_t address_len = 0;
    if (port) *port = 0;
    if (out_len) *out_len = 0;
    if (!text || !out || !out_len) return SHIRO_E_ARG;
    if (endpoint_from_text(text, len, out, &address_len, port) != 0) return SHIRO_E_UNSUPPORTED;
    *out_len = address_len;
    return SHIRO_OK;
}

static void parse_ports(const shiro_json *endpoint, shiro_account *out) {
    const shiro_json *ports = endpoint ? shiro_json_get(endpoint, "ports") : NULL;
    const shiro_json *item;
    if (!ports || shiro_json_kind(ports) != SHIRO_JSON_ARRAY) return;
    for (item = shiro_json_first(ports); item; item = shiro_json_next(item)) {
        int64_t value = 0;
        size_t index;
        int seen = 0;
        if (shiro_json_int(item, &value) != SHIRO_OK || value < 1 || value > 65535) continue;
        for (index = 0; index < out->port_count; ++index) {
            if (out->ports[index] == (uint16_t)value) { seen = 1; break; }
        }
        if (!seen && out->port_count < SHIRO_ACCOUNT_PORTS_MAX) out->ports[out->port_count++] = (uint16_t)value;
    }
}

static void add_port_if_missing(shiro_account *out, uint16_t port) {
    size_t i;
    if (!port) return;
    for (i = 0; i < out->port_count; ++i) if (out->ports[i] == port) return;
    if (out->port_count < SHIRO_ACCOUNT_PORTS_MAX) out->ports[out->port_count++] = port;
}

shiro_status shiro_account_parse(const char *json, size_t len, shiro_account *out) {
    shiro_json_doc *doc = NULL;
    const shiro_json *root, *config, *peers, *peer, *endpoint, *interface, *addresses;
    const shiro_json *node;
    const char *text;
    size_t text_len = 0;
    shiro_status status = SHIRO_E_MALFORMED;
    if (!json || !out) return SHIRO_E_ARG;
    memset(out, 0, sizeof(*out));
    if (shiro_json_parse(json, len, &doc) != SHIRO_OK) return SHIRO_E_MALFORMED;
    root = shiro_json_root(doc);
    if (!root || shiro_json_kind(root) != SHIRO_JSON_OBJECT) goto done;
    if (json_string_copy(root, "id", out->id, sizeof(out->id), 1) != 0) goto done;
    (void)json_string_copy(root, "token", out->token, sizeof(out->token), 0);
    config = shiro_json_get(root, "config");
    if (!config || shiro_json_kind(config) != SHIRO_JSON_OBJECT) goto done;
    node = shiro_json_get(config, "client_id");
    if (node && shiro_json_kind(node) == SHIRO_JSON_STRING) {
        size_t got = 0;
        text = shiro_json_string(node, &text_len);
        if (text && shiro_base64_decode(text, text_len, out->client_id, sizeof(out->client_id), &got) == SHIRO_OK && got == 3) out->has_client_id = 1;
    }
    peers = shiro_json_get(config, "peers");
    peer = peers && shiro_json_kind(peers) == SHIRO_JSON_ARRAY ? shiro_json_first(peers) : NULL;
    if (!peer || shiro_json_kind(peer) != SHIRO_JSON_OBJECT) goto done;
    if (json_string_copy(peer, "public_key", out->peer_key, sizeof(out->peer_key), 1) != 0) goto done;
    endpoint = shiro_json_get(peer, "endpoint");
    if (endpoint && shiro_json_kind(endpoint) == SHIRO_JSON_OBJECT) {
        (void)json_string_copy(endpoint, "host", out->host, sizeof(out->host), 0);
        node = shiro_json_get(endpoint, "v4");
        if (node && shiro_json_kind(node) == SHIRO_JSON_STRING) {
            uint16_t port = 0;
            uint8_t address[16];
            uint8_t address_len = 0;
            text = shiro_json_string(node, &text_len);
            if (text && shiro_account_parse_endpoint(text, text_len, address, &address_len, &port) == SHIRO_OK && address_len == 4) {
                memcpy(out->endpoint4, address, 4);
                out->has_endpoint4 = 1;
                add_port_if_missing(out, port);
            }
        }
        node = shiro_json_get(endpoint, "v6");
        if (node && shiro_json_kind(node) == SHIRO_JSON_STRING) {
            uint16_t port = 0;
            uint8_t address[16];
            uint8_t address_len = 0;
            text = shiro_json_string(node, &text_len);
            if (text && shiro_account_parse_endpoint(text, text_len, address, &address_len, &port) == SHIRO_OK && address_len == 16) {
                memcpy(out->endpoint6, address, 16);
                out->has_endpoint6 = 1;
                add_port_if_missing(out, port);
            }
        }
        parse_ports(endpoint, out);
    }
    interface = shiro_json_get(config, "interface");
    addresses = interface && shiro_json_kind(interface) == SHIRO_JSON_OBJECT ? shiro_json_get(interface, "addresses") : NULL;
    if (addresses && shiro_json_kind(addresses) == SHIRO_JSON_OBJECT) {
        node = shiro_json_get(addresses, "v4");
        if (node && shiro_json_kind(node) == SHIRO_JSON_STRING) {
            text = shiro_json_string(node, &text_len);
            if (text && shiro_ipv4_parse(text, text_len, out->address4) == SHIRO_OK) out->has_address4 = 1;
        }
        node = shiro_json_get(addresses, "v6");
        if (node && shiro_json_kind(node) == SHIRO_JSON_STRING) {
            text = shiro_json_string(node, &text_len);
            if (text && shiro_ipv6_parse(text, text_len, out->address6) == SHIRO_OK) out->has_address6 = 1;
        }
    }
    if (!out->peer_key[0] || (!out->has_endpoint4 && !out->has_endpoint6 && !out->host[0]) ||
        (!out->has_address4 && !out->has_address6)) goto done;
    status = SHIRO_OK;
done:
    shiro_json_free(doc);
    if (status != SHIRO_OK) memset(out, 0, sizeof(*out));
    return status;
}

void shiro_account_keep_token(shiro_account *account, const shiro_account *previous) {
    if (account && previous && !account->token[0]) {
        memcpy(account->token, previous->token, sizeof(account->token));
    }
}
