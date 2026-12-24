#ifndef SHIRO_DNS_H
#define SHIRO_DNS_H

#include <stddef.h>

#include "shiro_status.h"

/* the resolver on ios 5-9 follows the primary network service, which is still
   the wifi router. a temporary configd service puts the utun above it and
   points the resolver at the tunnel. ios 10 and later keep wifi as primary and
   take a supplemental resolver instead. the keys are temporary, so a daemon
   that dies does not leave the device without working dns */

typedef struct shiro_dns {
    void *store;
} shiro_dns;

void shiro_dns_init(shiro_dns *dns);
shiro_status shiro_dns_publish(shiro_dns *dns, const char *ifname, const char *local4, const char *peer4,
                               const char *const *servers, size_t count, char *reason, size_t reason_cap);
void shiro_dns_withdraw(shiro_dns *dns);

#endif
