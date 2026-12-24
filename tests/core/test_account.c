#include <stdlib.h>
#include <string.h>

#include "test_util.h"
#include "shiro_account.h"
#include "shiro_profile.h"
#include "shiro_register.h"
#include "shiro_warp_profile.h"

static const char *wg_peer = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=";

static const char *base_response =
    "{\"id\":\"device-1\",\"token\":\"token-1\",\"config\":{\"client_id\":\"AQID\",\"peers\":[{\"public_key\":\"%s\","
    "\"endpoint\":{\"v4\":\"162.159.192.1:2408\",\"ports\":[2408,500]}}],\"interface\":{\"addresses\":"
    "{\"v4\":\"172.16.0.2\",\"v6\":\"2606:4700:110:8a36::2\"}}}}";

static char *response_with(const char *public_key) {
    size_t length = strlen(base_response) + strlen(public_key) + 1;
    char *text = malloc(length);
    CHECK(text != NULL);
    snprintf(text, length, base_response, public_key);
    return text;
}

typedef struct fake_transport {
    int calls;
    int patch_ok;
    char patch_body[1024];
    char patch_auth[512];
} fake_transport;

static shiro_status fake_call(void *context, const char *method, const char *path, const char *bearer,
                              const char *body, size_t body_len, int *http_status, uint8_t **response,
                              size_t *response_len, char *error, size_t error_cap) {
    fake_transport *fake = context;
    char *text;
    (void)path;
    (void)error;
    (void)error_cap;
    fake->calls++;
    if (strcmp(method, "POST") == 0) {
        text = response_with(wg_peer);
        *http_status = 200;
    } else {
        const char *pem = "-----BEGIN PUBLIC KEY-----\\nAAAA\\n-----END PUBLIC KEY-----";
        if (body_len >= sizeof(fake->patch_body)) return SHIRO_E_LIMIT;
        memcpy(fake->patch_body, body, body_len);
        fake->patch_body[body_len] = '\0';
        if (bearer) {
            snprintf(fake->patch_auth, sizeof(fake->patch_auth), "%s", bearer);
        }
        fake->patch_ok = 1;
        text = response_with(pem);
        *http_status = 200;
    }
    *response = (uint8_t *)text;
    *response_len = strlen(text);
    return SHIRO_OK;
}

int main(void) {
    shiro_account account;
    shiro_profile profile;
    char json[4096];
    snprintf(json, sizeof(json), base_response, wg_peer);
    CHECK_INT(shiro_account_parse(json, strlen(json), &account), SHIRO_OK);
    CHECK_STR(account.id, "device-1");
    CHECK_STR(account.token, "token-1");
    CHECK_INT(account.has_client_id, 1);
    CHECK_INT(account.has_endpoint4, 1);
    CHECK_INT(account.has_endpoint6, 0);
    CHECK_INT(account.port_count, 2);
    CHECK_INT(account.ports[0], 2408);
    CHECK_INT(account.ports[1], 500);
    CHECK_INT(account.has_address4, 1);
    CHECK_INT(account.has_address6, 1);
    CHECK(memcmp(account.client_id, "\x01\x02\x03", 3) == 0);
    {
        fake_transport fake;
        shiro_warp_transport transport;
        memset(&fake, 0, sizeof(fake));
        memset(&transport, 0, sizeof(transport));
        transport.context = &fake;
        transport.call = fake_call;
        account.has_wg_private = 1;
        memset(account.wg_private, 0x11, sizeof(account.wg_private));
        CHECK_INT(shiro_warp_register(&transport, SHIRO_WARP_WIREGUARD, "test", &account, json, sizeof(json)), SHIRO_OK);
        CHECK_INT(fake.calls, 1);
        CHECK_INT(account.has_wg_private, 1);
        CHECK_INT(shiro_profile_from_warp_account(&account, SHIRO_WARP_WIREGUARD, "test", &profile), SHIRO_OK);
        CHECK_INT(profile.kind, SHIRO_PROFILE_WIREGUARD);
        CHECK_INT(profile.address4_count, 1);
        CHECK_INT(profile.endpoint_port_count, 2);
    }
    {
        fake_transport fake;
        shiro_warp_transport transport;
        shiro_account masque;
        memset(&fake, 0, sizeof(fake));
        memset(&transport, 0, sizeof(transport));
        transport.context = &fake;
        transport.call = fake_call;
        memset(&masque, 0, sizeof(masque));
        CHECK_INT(shiro_warp_register(&transport, SHIRO_WARP_MASQUE, "test", &masque, json, sizeof(json)), SHIRO_OK);
        CHECK_INT(fake.calls, 2);
        CHECK(fake.patch_ok);
        CHECK(strstr(fake.patch_auth, "Bearer token-1") != NULL);
        CHECK(strstr(fake.patch_body, "\"key_type\":\"secp256r1\"") != NULL);
        CHECK(strstr(fake.patch_body, "\"tunnel_type\":\"masque\"") != NULL);
        CHECK(masque.ec_private_len > 0);
        CHECK(strncmp(masque.peer_key, "-----BEGIN", 10) == 0);
        CHECK_INT(shiro_profile_from_warp_account(&masque, SHIRO_WARP_MASQUE, "test", &profile), SHIRO_OK);
        CHECK_INT(profile.kind, SHIRO_PROFILE_MASQUE);
        CHECK_STR(profile.endpoint_host, "162.159.198.2");
        CHECK_STR(profile.server_name, "consumer-masque.cloudflareclient.com");
        CHECK_INT(profile.endpoint_ports[0], 443);
    }
    puts("account ok");
    return 0;
}
