#ifndef SHIRO_MASQUE_H
#define SHIRO_MASQUE_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_profile.h"
#include "shiro_status.h"

/* the tls and http/2 side of connect-ip. the caller supplies the dial address
   and port, drives the socket with poll, and writes the packets that come out
   of the receive queue to its utun. no route or interface is touched here */

#define SHIRO_MASQUE_PACKET_MAX 1600u
#define SHIRO_MASQUE_RX_SLOTS 64u

typedef struct shiro_masque shiro_masque;

typedef struct shiro_masque_stats {
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint64_t packets_in;
    uint64_t packets_out;
    uint64_t rx_dropped;
    uint64_t tx_dropped;
} shiro_masque_stats;

/* starts a non-blocking tcp connection to endpoint:port. the profile must be
   kind masque and valid. the auth key, the pin and the server name are copied */
shiro_status shiro_masque_connect(shiro_masque **out, const shiro_profile *profile,
                                  const uint8_t *endpoint, uint8_t endpoint_len, uint16_t port,
                                  int64_t now_ms, char *error, size_t error_cap);

/* poll events for the next step, and the step itself. a step handles data
   that is ready, moves queued http/2 bytes into tls, and enforces the timeouts.
   SHIRO_E_TIMEOUT and protocol errors are fatal for this object */
short shiro_masque_events(const shiro_masque *masque);
shiro_status shiro_masque_step(shiro_masque *masque, short revents, int64_t now_ms, char *error, size_t error_cap);

int shiro_masque_ready(const shiro_masque *masque);
int shiro_masque_fd(const shiro_masque *masque);
const char *shiro_masque_state_name(const shiro_masque *masque);

/* queue one ip packet as a datagram capsule. SHIRO_E_LIMIT means the http/2
   or tls send buffer was full and the packet was not sent */
shiro_status shiro_masque_send_packet(shiro_masque *masque, const uint8_t *packet, size_t len);

/* removes one complete ip packet from the receive queue. SHIRO_E_NOTFOUND
   when the queue is empty. the packet is already trimmed to its ip length */
shiro_status shiro_masque_pop_packet(shiro_masque *masque, uint8_t *packet, size_t cap, size_t *len);

void shiro_masque_get_stats(const shiro_masque *masque, shiro_masque_stats *stats);
void shiro_masque_close(shiro_masque *masque);

#endif
