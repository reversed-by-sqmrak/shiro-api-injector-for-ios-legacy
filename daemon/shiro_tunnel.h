#ifndef SHIRO_TUNNEL_H
#define SHIRO_TUNNEL_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_dns.h"
#include "shiro_profile.h"
#include "tun_plan.h"
#include "utun_device.h"

/* owns the utun descriptor, routes and resolver of one active tunnel. the
   endpoint pin and the split defaults are built before the interface exists,
   applied in plan order only after the transport has authenticated, and
   undone in reverse order. the journal lets the next daemon remove pins that
   outlived a killed process */

typedef struct shiro_tunnel {
    utun_device_t device;
    tun_plan_t plan;
    shiro_dns dns;
    int applied;
    char journal[512];
} shiro_tunnel;

void shiro_tunnel_init(shiro_tunnel *tunnel);

/* removes the leftovers of a daemon that did not close its tunnel */
shiro_status shiro_tunnel_recover(const char *journal);

/* opens the utun and builds the route plan. no route is changed here */
shiro_status shiro_tunnel_open(shiro_tunnel *tunnel, const uint8_t *endpoint, uint8_t endpoint_len,
                               const shiro_profile *profile, const char *journal, char *error, size_t error_cap);

/* configures the interface, applies the plan and publishes the resolver */
shiro_status shiro_tunnel_activate(shiro_tunnel *tunnel, const shiro_profile *profile, char *error, size_t error_cap);

/* withdraws dns, reverts routes, removes the journal and closes utun */
void shiro_tunnel_close(shiro_tunnel *tunnel);

/* the physical interface the route plan was built against */
const char *shiro_tunnel_physical(const shiro_tunnel *tunnel);

#endif
