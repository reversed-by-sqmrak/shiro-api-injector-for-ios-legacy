#ifndef SHIRO_PROFILE_H
#define SHIRO_PROFILE_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"
#include "shiro_json.h"

/* a profile is the whole description of one tunnel: a wireguard or amneziawg
   peer, or a cloudflare masque device. it never owns a socket and never
   contains the clock. the parser accepts a wireguard .conf and the profile
   json the store writes, and both end in this same validated record */

#define SHIRO_PROFILE_MAX 32u
#define SHIRO_PROFILE_NAME_MAX 64u
#define SHIRO_PROFILE_HOST_MAX 256u
#define SHIRO_PROFILE_PORTS_MAX 16u
#define SHIRO_PROFILE_ADDRESSES_MAX 2u
#define SHIRO_PROFILE_DNS_MAX 4u
#define SHIRO_PROFILE_SIGNATURES 5u
#define SHIRO_PROFILE_SIGNATURE_TEXT_MAX 1024u
#define SHIRO_PROFILE_SIGNATURE_BYTES_MAX 1400u
#define SHIRO_PROFILE_KEY_TEXT_MAX 64u
#define SHIRO_PROFILE_EC_KEY_MAX 512u
#define SHIRO_PROFILE_TOKEN_MAX 512u
#define SHIRO_PROFILE_DEVICE_ID_MAX 64u
#define SHIRO_PROFILE_PEER_PEM_MAX 2048u
#define SHIRO_PROFILE_SERVER_NAME_MAX 256u
#define SHIRO_PROFILE_AUTHORITY_MAX 256u
#define SHIRO_PROFILE_PATH_MAX 128u
#define SHIRO_PROFILE_NAT64_LABEL_MAX 48u
#define SHIRO_PROFILE_CONF_MAX (64u * 1024u)

typedef enum shiro_profile_kind {
    SHIRO_PROFILE_WIREGUARD = 1,
    SHIRO_PROFILE_MASQUE = 2
} shiro_profile_kind;

typedef struct shiro_profile {
    uint32_t id;
    char name[SHIRO_PROFILE_NAME_MAX];
    shiro_profile_kind kind;
    int is_warp;

    /* the peer. for wireguard it may be a name; for masque it is the ipv4 the
       tls connection dials. the server name is the SNI and the certificate
       identity, which is not always the endpoint name */
    char endpoint_host[SHIRO_PROFILE_HOST_MAX];
    uint16_t endpoint_ports[SHIRO_PROFILE_PORTS_MAX];
    size_t endpoint_port_count;

    uint8_t address4[SHIRO_PROFILE_ADDRESSES_MAX][4];
    size_t address4_count;
    uint8_t address6[SHIRO_PROFILE_ADDRESSES_MAX][16];
    size_t address6_count;
    char dns[SHIRO_PROFILE_DNS_MAX][64];
    size_t dns_count;
    uint16_t mtu;

    uint8_t private_key[32];
    uint8_t peer_public[32];
    uint8_t preshared[32];
    int has_preshared;
    uint8_t reserved[3];
    int has_reserved;

    /* amneziawg framing. zero means the wireguard value */
    uint16_t jc, jmin, jmax;
    uint16_t s1, s2;
    uint32_t h1, h2, h3, h4;
    char signatures[SHIRO_PROFILE_SIGNATURES][SHIRO_PROFILE_SIGNATURE_TEXT_MAX];

    /* masque. the private key is an ecdsa p-256 key in sec1 der, the server
       key is the pem of the key enrolled with the device. no public ca can
       authenticate that cert, the exact key is the trust anchor */
    char server_name[SHIRO_PROFILE_SERVER_NAME_MAX];
    char authority[SHIRO_PROFILE_AUTHORITY_MAX];
    char path[SHIRO_PROFILE_PATH_MAX];
    char device_id[SHIRO_PROFILE_DEVICE_ID_MAX];
    char token[SHIRO_PROFILE_TOKEN_MAX];
    uint8_t ec_private[SHIRO_PROFILE_EC_KEY_MAX];
    size_t ec_private_len;
    char peer_pem[SHIRO_PROFILE_PEER_PEM_MAX];

    /* nat64 exit. when set, endpoint_host must hold an ipv4 address and the
       dial target is synthesized from this prefix every time */
    uint8_t nat64_prefix[12];
    int has_nat64;
    char nat64_label[SHIRO_PROFILE_NAT64_LABEL_MAX];
} shiro_profile;

/* reads a wireguard or amneziawg .conf. the name is used as given when it is
   not empty; otherwise a name is made from the peer host. a file with more
   than one [Peer] is refused instead of silently dropping servers */
shiro_status shiro_profile_from_conf(const char *text, size_t text_len, const char *name, shiro_profile *out);

/* the native profile object. one object, not a store wrapper */
shiro_status shiro_profile_from_json(const char *text, size_t len, shiro_profile *out);
shiro_status shiro_profile_from_json_node(const shiro_json *node, shiro_profile *out);

/* writes the profile as a json object. out must already be positioned in an
   object or array, see shiro_json_out_* */
void shiro_profile_write_json(shiro_json_out *writer, const shiro_profile *profile);
shiro_status shiro_profile_to_json(const shiro_profile *profile, char *out, size_t cap, size_t *len);

shiro_status shiro_profile_validate(const shiro_profile *profile);
/* checks the fields that only a masque profile has; called by validate */
shiro_status shiro_profile_validate_masque(const shiro_profile *profile);

/* the endpoint a transport should dial now. a numeric host is returned as is.
   with nat64 set an ipv4 endpoint is synthesized under the prefix and the
   result is ipv6, so the caller learns the family from out_len. resolving a
   name is the daemon's job; this function only parses literals */
shiro_status shiro_profile_endpoint_address(const shiro_profile *profile, uint16_t port, uint8_t out[16],
                                            uint8_t *out_len, int *is_nat64);

/* copies a name the user typed, trimming surrounding space, and returns
   SHIRO_E_MALFORMED when it would not fit or is empty */
shiro_status shiro_profile_name_set(shiro_profile *profile, const char *name);

#endif
