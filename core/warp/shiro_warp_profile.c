#include "shiro_warp_profile.h"

#include <stdio.h>
#include <string.h>

#include "shiro_base64.h"
#include "shiro_ip.h"

static void copy_text(char *out, size_t cap, const char *text) {
    snprintf(out, cap, "%s", text ? text : "");
}

static shiro_status set_endpoint(shiro_profile *profile, const shiro_account *account) {
    char text[64];
    if (account->has_endpoint4) {
        if (shiro_ip_format(account->endpoint4, 4, text, sizeof(text)) != 0) return SHIRO_E_MALFORMED;
        copy_text(profile->endpoint_host, sizeof(profile->endpoint_host), text);
        return SHIRO_OK;
    }
    if (account->has_endpoint6) {
        if (shiro_ip_format(account->endpoint6, 16, text, sizeof(text)) != 0) return SHIRO_E_MALFORMED;
        copy_text(profile->endpoint_host, sizeof(profile->endpoint_host), text);
        return SHIRO_OK;
    }
    if (account->host[0] && strchr(account->host, ':') == NULL) {
        copy_text(profile->endpoint_host, sizeof(profile->endpoint_host), account->host);
        return SHIRO_OK;
    }
    return SHIRO_E_MALFORMED;
}

shiro_status shiro_profile_from_warp_account(const shiro_account *account, shiro_warp_mode mode,
                                             const char *name, shiro_profile *out) {
    shiro_status status;
    size_t i;
    if (!account || !out) return SHIRO_E_ARG;
    if (name && !name[0]) name = NULL;
    memset(out, 0, sizeof(*out));
    out->kind = mode == SHIRO_WARP_MASQUE ? SHIRO_PROFILE_MASQUE : SHIRO_PROFILE_WIREGUARD;
    out->is_warp = 1;
    out->mtu = 1280;
    out->h1 = 0;
    out->h2 = 0;
    out->h4 = 0;
    if (account->has_client_id) {
        memcpy(out->reserved, account->client_id, 3);
        out->has_reserved = 1;
    }
    if (account->has_address4) {
        memcpy(out->address4[0], account->address4, 4);
        out->address4_count = 1;
    }
    if (account->has_address6) {
        memcpy(out->address6[0], account->address6, 16);
        out->address6_count = 1;
    }
    if (!out->address4_count && !out->address6_count) return SHIRO_E_MALFORMED;
    copy_text(out->dns[0], sizeof(out->dns[0]), SHIRO_WARP_DNS);
    out->dns_count = 1;
    status = shiro_profile_name_set(out, name ? name : (mode == SHIRO_WARP_MASQUE ? "WARP MASQUE" : "WARP"));
    if (status != SHIRO_OK) return status;
    if (mode == SHIRO_WARP_WIREGUARD) {
        size_t got = 0;
        if (!account->has_wg_private) return SHIRO_E_MALFORMED;
        memcpy(out->private_key, account->wg_private, 32);
        if (shiro_base64_decode(account->peer_key, strlen(account->peer_key), out->peer_public, 32, &got) != SHIRO_OK || got != 32) return SHIRO_E_MALFORMED;
        if (account->port_count == 0) {
            out->endpoint_ports[0] = 2408;
            out->endpoint_port_count = 1;
        } else {
            for (i = 0; i < account->port_count && i < SHIRO_PROFILE_PORTS_MAX; ++i) out->endpoint_ports[i] = account->ports[i];
            out->endpoint_port_count = i;
        }
        status = set_endpoint(out, account);
        if (status != SHIRO_OK) return status;
        out->jc = 4;
        out->jmin = 40;
        out->jmax = 70;
    } else if (mode == SHIRO_WARP_MASQUE) {
        if (account->ec_private_len == 0 || account->ec_private_len > sizeof(out->ec_private)) return SHIRO_E_MALFORMED;
        if (strncmp(account->peer_key, "-----BEGIN ", 11) != 0) return SHIRO_E_MALFORMED;
        memcpy(out->ec_private, account->ec_private, account->ec_private_len);
        out->ec_private_len = account->ec_private_len;
        copy_text(out->peer_pem, sizeof(out->peer_pem), account->peer_key);
        copy_text(out->server_name, sizeof(out->server_name), SHIRO_WARP_MASQUE_SERVER_NAME);
        copy_text(out->authority, sizeof(out->authority), SHIRO_WARP_MASQUE_AUTHORITY);
        copy_text(out->path, sizeof(out->path), SHIRO_WARP_MASQUE_PATH);
        copy_text(out->device_id, sizeof(out->device_id), account->id);
        copy_text(out->token, sizeof(out->token), account->token);
        copy_text(out->endpoint_host, sizeof(out->endpoint_host), SHIRO_WARP_MASQUE_IP);
        out->endpoint_ports[0] = 443;
        out->endpoint_port_count = 1;
    } else {
        return SHIRO_E_ARG;
    }
    status = shiro_profile_validate(out);
    if (status != SHIRO_OK) memset(out, 0, sizeof(*out));
    return status;
}
