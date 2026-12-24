#ifndef SHIRO_ACCOUNT_H
#define SHIRO_ACCOUNT_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* one cloudflare device account as the registration api returns it. the
   wireguard peer key and the masque endpoint key use the same json field, so
   the parser keeps the text and lets the caller decide which kind it is.

   the private half is generated here and never parsed from the reply. token
   is only present on the create call, and a patch reply that omits it must
   not erase the token from the create call */

#define SHIRO_ACCOUNT_ID_MAX 64u
#define SHIRO_ACCOUNT_TOKEN_MAX 512u
#define SHIRO_ACCOUNT_PEER_KEY_MAX 2048u
#define SHIRO_ACCOUNT_HOST_MAX 256u
#define SHIRO_ACCOUNT_PORTS_MAX 16u
#define SHIRO_ACCOUNT_EC_KEY_MAX 512u

typedef struct shiro_account {
    char id[SHIRO_ACCOUNT_ID_MAX];
    char token[SHIRO_ACCOUNT_TOKEN_MAX];
    uint8_t client_id[3];
    int has_client_id;
    char peer_key[SHIRO_ACCOUNT_PEER_KEY_MAX];
    char host[SHIRO_ACCOUNT_HOST_MAX];
    uint8_t endpoint4[4], endpoint6[16];
    int has_endpoint4, has_endpoint6;
    uint16_t ports[SHIRO_ACCOUNT_PORTS_MAX];
    size_t port_count;
    uint8_t address4[4], address6[16];
    int has_address4, has_address6;
    uint8_t ec_private[SHIRO_ACCOUNT_EC_KEY_MAX];
    size_t ec_private_len;
    uint8_t ec_public[SHIRO_ACCOUNT_EC_KEY_MAX];
    size_t ec_public_len;
    uint8_t wg_private[32];
    int has_wg_private;
} shiro_account;

shiro_status shiro_account_parse(const char *json, size_t len, shiro_account *out);

/* fills the fields of a copy of old from the reply and restores the token
   when the reply left it empty */
void shiro_account_keep_token(shiro_account *account, const shiro_account *previous);

/* "1.2.3.4[:port]" and "[v6][:port]" into a family address. returns the port
   seen in the text, or zero. SHIRO_E_UNSUPPORTED for a host name. */
shiro_status shiro_account_parse_endpoint(const char *text, size_t len, uint8_t out[16], uint8_t *out_len, uint16_t *port);

#endif
