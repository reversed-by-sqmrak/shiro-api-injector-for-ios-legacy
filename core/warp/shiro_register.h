#ifndef SHIRO_REGISTER_H
#define SHIRO_REGISTER_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_account.h"

/* the two device kinds cloudflare sells: a wireguard peer and a masque peer
   with an enrolled ecdsa key. both start with the same create call; the
   masque path then patches the device key to p-256 and switches the tunnel
   type */

typedef enum shiro_warp_mode {
    SHIRO_WARP_WIREGUARD = 1,
    SHIRO_WARP_MASQUE = 2
} shiro_warp_mode;

/* the daemon owns the https call. this boundary lets the host tests replace
   it with a table of canned replies while keeping the request bodies, the
   enrollment order and the token rules in one tested place. the callback
   returns malloc'd response bytes and sets http_status, or returns an error
   and leaves the response null */
typedef struct shiro_warp_transport {
    void *context;
    shiro_status (*call)(void *context, const char *method, const char *path,
                         const char *bearer, const char *body, size_t body_len,
                         int *http_status, uint8_t **response, size_t *response_len,
                         char *error, size_t error_cap);
} shiro_warp_transport;

/* create a device. name is only used for the masque device label and may be
   empty. the returned account owns no memory */
shiro_status shiro_warp_register(const shiro_warp_transport *transport, shiro_warp_mode mode,
                                 const char *name, shiro_account *out, char *error, size_t error_cap);

#endif
