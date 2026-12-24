#ifndef SHIRO_NAT64_H
#define SHIRO_NAT64_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* a public nat64 prefix is the exit choice. the client dials the warp server
   through that prefix, so the server sees the country of the translator and
   gives the device an exit there. only the prefix is stored; the remaining
   four bytes come from the ipv4 server address on every connect */

#define SHIRO_NAT64_PREFIX_LEN 12u
#define SHIRO_NAT64_LABEL_MAX 48u

typedef struct shiro_nat64_route {
    const char *label;
    const char *prefix;
} shiro_nat64_route;

/* the known public translators, from the lists the community keeps. every
   entry is a /96 with a zero interface id. the caller also accepts a custom
   prefix of its own */
const shiro_nat64_route *shiro_nat64_routes(size_t *count);

/* "2a00:1098:2b::/96". the prefix must be /96 and its last 32 bits must be
   zero; unspecified, loopback, link-local, multicast and zone ids are refused
   because none of them can be a destination this device dials */
shiro_status shiro_nat64_parse_prefix(const char *text, size_t text_len, uint8_t out[SHIRO_NAT64_PREFIX_LEN]);
int shiro_nat64_format_prefix(const uint8_t prefix[SHIRO_NAT64_PREFIX_LEN], char *out, size_t cap);

/* prefix:: and the ipv4 bytes */
void shiro_nat64_synthesize(const uint8_t prefix[SHIRO_NAT64_PREFIX_LEN], const uint8_t ipv4[4], uint8_t out[16]);

/* the display label of a prefix in the built-in list, or "custom" when it is
   not one of them. the caller owns the returned string as a static string */
const char *shiro_nat64_label_for(const uint8_t prefix[SHIRO_NAT64_PREFIX_LEN]);

#endif
