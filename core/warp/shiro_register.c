#include "shiro_register.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "shiro_base64.h"
#include "shiro_bytes.h"
#include "shiro_cert.h"
#include "shiro_ip.h"
#include "shiro_json.h"
#include "shiro_random.h"
#include "shiro_warp.h"

#define REGISTRATION_PATH "/v0a4471/reg"
#define REGISTRATION_BODY_MAX 2048u
#define ENROLL_BODY_MAX 2048u

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static shiro_status register_timestamp(char out[64]) {
    struct timeval tv;
    struct tm timeinfo;
    time_t now = time(NULL);
    if (!gmtime_r(&now, &timeinfo)) return SHIRO_E_CRYPTO;
    if (gettimeofday(&tv, NULL) != 0) tv.tv_usec = 0;
    snprintf(out, 64, "%04d-%02d-%02dT%02d:%02d:%02d.%03d+00:00",
             timeinfo.tm_year + 1900, timeinfo.tm_mon + 1, timeinfo.tm_mday,
             timeinfo.tm_hour, timeinfo.tm_min, timeinfo.tm_sec, (int)(tv.tv_usec / 1000));
    return SHIRO_OK;
}

static shiro_status install_id(char out[SHIRO_WARP_INSTALL_ID_LEN + 1]) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    uint8_t bytes[SHIRO_WARP_INSTALL_ID_LEN];
    size_t i;
    shiro_status status = shiro_random(bytes, sizeof(bytes));
    if (status != SHIRO_OK) return status;
    for (i = 0; i < sizeof(bytes); ++i) out[i] = alphabet[bytes[i] % (sizeof(alphabet) - 1)];
    out[SHIRO_WARP_INSTALL_ID_LEN] = '\0';
    shiro_wipe(bytes, sizeof(bytes));
    return SHIRO_OK;
}

static shiro_status check_status(int http_status, char *error, size_t cap) {
    if (http_status >= 200 && http_status <= 299) return SHIRO_OK;
    if (http_status == 429) set_error(error, cap, "Cloudflare is limiting registrations, try again later");
    else if (http_status == 403) set_error(error, cap, "Cloudflare refused the registration");
    else if (http_status >= 500) set_error(error, cap, "Cloudflare registration is unavailable");
    else if (http_status >= 400) set_error(error, cap, "Cloudflare rejected the registration");
    else set_error(error, cap, "Cloudflare returned an unexpected answer");
    return SHIRO_E_RPC;
}

static shiro_status call_transport(const shiro_warp_transport *transport, const char *method, const char *path,
                                   const char *bearer, const char *body, size_t body_len,
                                   uint8_t **response, size_t *response_len, int *http_status,
                                   char *error, size_t error_cap) {
    int status = 0;
    shiro_status result;
    if (response) *response = NULL;
    if (response_len) *response_len = 0;
    if (http_status) *http_status = 0;
    if (!transport || !transport->call) { set_error(error, error_cap, "registration transport is unavailable"); return SHIRO_E_ARG; }
    result = transport->call(transport->context, method, path, bearer, body, body_len,
                             &status, response, response_len, error, error_cap);
    if (http_status) *http_status = status;
    if (result != SHIRO_OK) return result;
    return check_status(status, error, error_cap);
}

static shiro_status enroll_masque(const shiro_warp_transport *transport, const shiro_account *initial,
                                  const char *name, const uint8_t ec_public[SHIRO_ACCOUNT_EC_KEY_MAX],
                                  size_t ec_public_len, shiro_account *out, char *error, size_t error_cap) {
    char public_text[1024], path[128], body[ENROLL_BODY_MAX], bearer[SHIRO_ACCOUNT_TOKEN_MAX + 8];
    shiro_json_out json;
    size_t public_text_len = 0, body_len = 0;
    int status = 0;
    shiro_status result;
    uint8_t *response = NULL;
    size_t response_len = 0;
    shiro_account patched;
    int written;
    if (shiro_base64_encode(ec_public, ec_public_len, public_text, sizeof(public_text), &public_text_len) != SHIRO_OK) return SHIRO_E_LIMIT;
    written = snprintf(path, sizeof(path), "%s/%s", REGISTRATION_PATH, initial->id);
    if (written < 0 || (size_t)written >= sizeof(path)) { set_error(error, error_cap, "the device id is too long"); return SHIRO_E_LIMIT; }
    shiro_json_out_init(&json, body, sizeof(body));
    shiro_json_out_object(&json);
    shiro_json_out_key(&json, "key");
    shiro_json_out_string(&json, public_text);
    shiro_json_out_key(&json, "key_type");
    shiro_json_out_string(&json, "secp256r1");
    shiro_json_out_key(&json, "tunnel_type");
    shiro_json_out_string(&json, "masque");
    if (name && name[0]) {
        shiro_json_out_key(&json, "name");
        shiro_json_out_string(&json, name);
    }
    shiro_json_out_end(&json);
    if (shiro_json_out_finish(&json, &body_len) != SHIRO_OK) return SHIRO_E_LIMIT;
    snprintf(bearer, sizeof(bearer), "Bearer %s", initial->token);
    result = call_transport(transport, "PATCH", path, bearer, body, body_len, &response, &response_len, &status, error, error_cap);
    if (result != SHIRO_OK) { free(response); return result; }
    memset(&patched, 0, sizeof(patched));
    result = shiro_account_parse((const char *)response, response_len, &patched);
    free(response);
    if (result != SHIRO_OK) { set_error(error, error_cap, "Cloudflare returned an unusable device description"); return result; }
    if (patched.peer_key[0] != '-' || strstr(patched.peer_key, "BEGIN PUBLIC KEY") == NULL) {
        set_error(error, error_cap, "Cloudflare did not return the masque server key");
        shiro_wipe(&patched, sizeof(patched));
        return SHIRO_E_MALFORMED;
    }
    shiro_account_keep_token(&patched, initial);
    if (!patched.token[0]) {
        set_error(error, error_cap, "Cloudflare did not return a device token");
        shiro_wipe(&patched, sizeof(patched));
        return SHIRO_E_MALFORMED;
    }
    *out = patched;
    return SHIRO_OK;
}

static shiro_status create_wireguard(const shiro_warp_transport *transport, const char *install, const char *tos,
                                     uint8_t private_key[32], uint8_t public_key[32], shiro_account *out,
                                     char *error, size_t error_cap) {
    char body[REGISTRATION_BODY_MAX];
    size_t body_len = 0;
    uint8_t *response = NULL;
    size_t response_len = 0;
    int status = 0;
    shiro_status result;
    shiro_account account;
    result = shiro_warp_generate_key(private_key, public_key);
    if (result != SHIRO_OK) { set_error(error, error_cap, "cannot generate the device key"); return result; }
    result = shiro_warp_registration_body(public_key, install, tos, body, sizeof(body), &body_len);
    if (result != SHIRO_OK) { set_error(error, error_cap, "cannot build the registration body"); return result; }
    result = call_transport(transport, "POST", REGISTRATION_PATH, NULL, body, body_len, &response, &response_len, &status, error, error_cap);
    if (result != SHIRO_OK) { free(response); return result; }
    memset(&account, 0, sizeof(account));
    result = shiro_account_parse((const char *)response, response_len, &account);
    free(response);
    if (result != SHIRO_OK) { set_error(error, error_cap, "Cloudflare returned an unusable device description"); return result; }
    if (!account.token[0]) {
        set_error(error, error_cap, "Cloudflare did not return a device token");
        shiro_wipe(&account, sizeof(account));
        return SHIRO_E_MALFORMED;
    }
    {
        size_t got = 0;
        uint8_t peer[32];
        if (shiro_base64_decode(account.peer_key, strlen(account.peer_key), peer, sizeof(peer), &got) != SHIRO_OK || got != 32) {
            set_error(error, error_cap, "Cloudflare returned a wireguard server key that is not 32 bytes");
            shiro_wipe(&account, sizeof(account));
            return SHIRO_E_MALFORMED;
        }
        shiro_wipe(peer, sizeof(peer));
    }
    account.has_wg_private = 1;
    memcpy(account.wg_private, private_key, 32);
    *out = account;
    return SHIRO_OK;
}

shiro_status shiro_warp_register(const shiro_warp_transport *transport, shiro_warp_mode mode,
                                 const char *name, shiro_account *out, char *error, size_t error_cap) {
    char install[SHIRO_WARP_INSTALL_ID_LEN + 1], tos[64];
    uint8_t private_key[32], public_key[32];
    shiro_account initial, result_account;
    shiro_status status;
    if (!transport || !out) return SHIRO_E_ARG;
    memset(out, 0, sizeof(*out));
    memset(&initial, 0, sizeof(initial));
    memset(&result_account, 0, sizeof(result_account));
    if (error && error_cap) error[0] = '\0';
    status = install_id(install);
    if (status == SHIRO_OK) status = register_timestamp(tos);
    if (status != SHIRO_OK) goto done;
    status = create_wireguard(transport, install, tos, private_key, public_key, &initial, error, error_cap);
    if (status != SHIRO_OK) goto done;
    if (mode == SHIRO_WARP_WIREGUARD) {
        /* the peer's public key is already verified in create_wireguard */
        *out = initial;
        status = SHIRO_OK;
        goto done;
    }
    if (mode != SHIRO_WARP_MASQUE) { status = SHIRO_E_ARG; goto done; }
    {
        uint8_t ec_private[SHIRO_ACCOUNT_EC_KEY_MAX], ec_public[SHIRO_ACCOUNT_EC_KEY_MAX];
        size_t ec_private_len = 0, ec_public_len = 0;
        status = shiro_cert_ec_generate(ec_private, sizeof(ec_private), &ec_private_len,
                                        ec_public, sizeof(ec_public), &ec_public_len);
        if (status == SHIRO_OK) {
            result_account = initial;
            result_account.has_wg_private = 0;
            shiro_wipe(result_account.wg_private, sizeof(result_account.wg_private));
            if (ec_private_len > sizeof(result_account.ec_private) || ec_public_len > sizeof(result_account.ec_public)) {
                status = SHIRO_E_LIMIT;
            } else {
                memcpy(result_account.ec_private, ec_private, ec_private_len);
                result_account.ec_private_len = ec_private_len;
                memcpy(result_account.ec_public, ec_public, ec_public_len);
                result_account.ec_public_len = ec_public_len;
                status = enroll_masque(transport, &initial, name, ec_public, ec_public_len, out, error, error_cap);
            }
        } else {
            set_error(error, error_cap, "cannot generate the masque device key");
        }
        shiro_wipe(ec_private, sizeof(ec_private));
        shiro_wipe(ec_public, sizeof(ec_public));
        if (status != SHIRO_OK) goto done;
        out->ec_private_len = ec_private_len;
        out->ec_public_len = ec_public_len;
        memcpy(out->ec_private, result_account.ec_private, ec_private_len);
        memcpy(out->ec_public, result_account.ec_public, ec_public_len);
        out->has_wg_private = 0;
        shiro_wipe(out->wg_private, sizeof(out->wg_private));
    }
    status = SHIRO_OK;
done:
    shiro_wipe(private_key, sizeof(private_key));
    shiro_wipe(public_key, sizeof(public_key));
    shiro_wipe(&initial, sizeof(initial));
    shiro_wipe(&result_account, sizeof(result_account));
    if (status != SHIRO_OK) shiro_wipe(out, sizeof(*out));
    return status;
}
