#ifndef SHIRO_WG_LINK_H
#define SHIRO_WG_LINK_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_profile.h"
#include "shiro_status.h"

/* the udp side of one wireguard or amneziawg peer. it owns the handshake
   timer, the session, rekeying and the receive queue, but no route, utun or
   resolver. the caller picks the endpoint and drives poll */

#define SHIRO_WG_LINK_PACKET_MAX 1600u
#define SHIRO_WG_LINK_RX_SLOTS 64u

typedef struct shiro_wg_link shiro_wg_link;

typedef struct shiro_wg_link_stats {
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint64_t packets_in;
    uint64_t packets_out;
    uint64_t rx_dropped;
    uint64_t tx_dropped;
    uint32_t handshakes;
} shiro_wg_link_stats;

shiro_status shiro_wg_link_open(shiro_wg_link **out, const shiro_profile *profile,
                                const uint8_t *endpoint, uint8_t endpoint_len, uint16_t port,
                                int64_t now_ms, char *error, size_t error_cap);

short shiro_wg_link_events(const shiro_wg_link *link);
shiro_status shiro_wg_link_step(shiro_wg_link *link, short revents, int64_t now_ms, char *error, size_t error_cap);
int shiro_wg_link_ready(const shiro_wg_link *link);
int shiro_wg_link_fd(const shiro_wg_link *link);

shiro_status shiro_wg_link_send_packet(shiro_wg_link *link, const uint8_t *packet, size_t len);
shiro_status shiro_wg_link_pop_packet(shiro_wg_link *link, uint8_t *packet, size_t cap, size_t *len);
void shiro_wg_link_get_stats(const shiro_wg_link *link, shiro_wg_link_stats *stats);
void shiro_wg_link_close(shiro_wg_link *link);

#endif
