#ifndef SHIRO_NET_H
#define SHIRO_NET_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_profile.h"
#include "shiro_status.h"

/* turns the stored endpoint into the address a transport dials. a numeric
   host is used directly, a name is resolved, and a nat64 exit synthesizes an
   ipv6 address from the resolved ipv4. this is the only place that resolves
   tunnel endpoints, so the nat64 rule cannot be bypassed by one path */
shiro_status shiro_net_resolve_endpoint(const shiro_profile *profile, uint8_t out[16], uint8_t *out_len,
                                        char *error, size_t error_cap);

#endif
