#include "shiro_wg_link.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "shiro_bytes.h"
#include "shiro_ip.h"
#include "shiro_wg.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define W_CONNECT_TIMEOUT_MS 20000
#define W_HANDSHAKE_RETRY_MS 5000
#define W_KEEPALIVE_MS 25000
#define W_REKEY_AFTER_MS 120000
#define W_REJECT_AFTER_MS 180000

struct shiro_wg_link {
    int fd;
    int closed;
    uint8_t endpoint[16];
    uint8_t endpoint_len;
    uint16_t port;
    shiro_wg_config config;
    shiro_wg_handshake hs;
    shiro_wg_session session;
    int have_session;
    int64_t connect_deadline_ms;
    int64_t last_handshake_ms;
    int64_t last_data_send_ms;
    int64_t last_rx_ms;
    uint8_t rx[SHIRO_WG_LINK_RX_SLOTS][SHIRO_WG_LINK_PACKET_MAX];
    uint16_t rx_len[SHIRO_WG_LINK_RX_SLOTS];
    size_t rx_head;
    size_t rx_count;
    shiro_wg_link_stats stats;
    int data_sent;
};

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static int send_datagram(shiro_wg_link *link, const uint8_t *data, size_t len, int *error) {
    ssize_t n;
    if (error) *error = 0;
    for (;;) {
        n = send(link->fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n >= 0) break;
        if (errno == EINTR) continue;
        if (error) *error = errno;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            link->stats.tx_dropped++;
            return 0;
        }
        return -1;
    }
    if ((size_t)n != len) { link->stats.tx_dropped++; return 0; }
    link->stats.bytes_out += len;
    return 1;
}

typedef struct emit_context {
    shiro_wg_link *link;
} emit_context;

static void emit_datagram(void *context, const uint8_t *data, size_t len) {
    emit_context *emit = context;
    int error = 0;
    (void)send_datagram(emit->link, data, len, &error);
}

static shiro_status begin_handshake(shiro_wg_link *link, int64_t now_ms) {
    struct timeval tv;
    shiro_status status;
    emit_context context;
    gettimeofday(&tv, NULL);
    context.link = link;
    status = shiro_wg_handshake_begin(&link->hs, &link->config, (uint64_t)tv.tv_sec, (uint32_t)(tv.tv_usec * 1000u), emit_datagram, &context);
    if (status == SHIRO_OK) link->last_handshake_ms = now_ms;
    return status;
}

static void clear_session(shiro_wg_link *link) {
    shiro_wg_session_clear(&link->session);
    link->have_session = 0;
}

static void clear_handshake(shiro_wg_link *link) {
    shiro_wg_handshake_clear(&link->hs);
}

shiro_status shiro_wg_link_open(shiro_wg_link **out, const shiro_profile *profile,
                                const uint8_t *endpoint, uint8_t endpoint_len, uint16_t port,
                                int64_t now_ms, char *error, size_t error_cap) {
    shiro_wg_link *link;
    struct sockaddr_storage address;
    socklen_t address_len;
    int flags;
    if (out) *out = NULL;
    if (error && error_cap) error[0] = '\0';
    if (!out || !profile || !endpoint || !port || (endpoint_len != 4 && endpoint_len != 16)) return SHIRO_E_ARG;
    if (profile->kind != SHIRO_PROFILE_WIREGUARD || shiro_profile_validate(profile) != SHIRO_OK) return SHIRO_E_ARG;
    link = calloc(1, sizeof(*link));
    if (!link) return SHIRO_E_NOMEM;
    link->fd = -1;
    link->endpoint_len = endpoint_len;
    link->port = port;
    memcpy(link->endpoint, endpoint, endpoint_len);
    memset(&link->config, 0, sizeof(link->config));
    memcpy(link->config.private_key, profile->private_key, 32);
    memcpy(link->config.peer_public, profile->peer_public, 32);
    if (profile->has_preshared) memcpy(link->config.preshared, profile->preshared, 32);
    link->config.has_reserved = profile->has_reserved;
    if (profile->has_reserved) memcpy(link->config.reserved, profile->reserved, 3);
    link->config.junk_count = profile->jc;
    link->config.junk_min = profile->jmin;
    link->config.junk_max = profile->jmax;
    link->config.s1 = profile->s1;
    link->config.s2 = profile->s2;
    link->config.h1 = profile->h1;
    link->config.h2 = profile->h2;
    link->config.h4 = profile->h4;
    {
        size_t i;
        for (i = 0; i < SHIRO_WG_SIGNATURES; ++i) link->config.signature[i] = profile->signatures[i][0] ? profile->signatures[i] : NULL;
    }
    if (shiro_wg_config_check(&link->config) != SHIRO_OK) { set_error(error, error_cap, "the wireguard configuration is not valid"); goto fail; }
    memset(&address, 0, sizeof(address));
    if (endpoint_len == 4) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&address;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        memcpy(&v4->sin_addr, endpoint, 4);
        address_len = sizeof(*v4);
    } else {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&address;
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        memcpy(&v6->sin6_addr, endpoint, 16);
        address_len = sizeof(*v6);
    }
    link->fd = socket(address.ss_family, SOCK_DGRAM, 0);
    if (link->fd < 0) { set_error(error, error_cap, "cannot create the wireguard socket"); goto fail; }
    flags = fcntl(link->fd, F_GETFL, 0);
    if (flags >= 0) flags |= O_NONBLOCK;
    if (flags < 0 || fcntl(link->fd, F_SETFL, flags) != 0) { set_error(error, error_cap, "cannot make the wireguard socket non-blocking"); goto fail; }
    if (connect(link->fd, (struct sockaddr *)&address, address_len) != 0) { set_error(error, error_cap, "cannot connect the wireguard socket"); goto fail; }
    link->connect_deadline_ms = now_ms + W_CONNECT_TIMEOUT_MS;
    if (begin_handshake(link, now_ms) != SHIRO_OK) { set_error(error, error_cap, "cannot start the wireguard handshake"); goto fail; }
    *out = link;
    return SHIRO_OK;
fail:
    shiro_wg_link_close(link);
    return SHIRO_E_IO;
}

static shiro_status enqueue_packet(shiro_wg_link *link, const uint8_t *packet, size_t len) {
    size_t slot;
    if (len == 0 || len > SHIRO_WG_LINK_PACKET_MAX) return SHIRO_E_LIMIT;
    if (link->rx_count >= SHIRO_WG_LINK_RX_SLOTS) { link->stats.rx_dropped++; return SHIRO_E_LIMIT; }
    slot = (link->rx_head + link->rx_count) % SHIRO_WG_LINK_RX_SLOTS;
    memcpy(link->rx[slot], packet, len);
    link->rx_len[slot] = (uint16_t)len;
    link->rx_count++;
    return SHIRO_OK;
}

static shiro_status handle_datagram(shiro_wg_link *link, const uint8_t *data, size_t len, int64_t now_ms) {
    link->stats.bytes_in += len;
    link->last_rx_ms = now_ms;
    if (link->hs.pending) {
        shiro_wg_session fresh;
        shiro_status status = shiro_wg_handshake_finish(&link->hs, data, len, (uint64_t)now_ms, &fresh);
        if (status == SHIRO_OK) {
            shiro_wg_session_clear(&link->session);
            link->session = fresh;
            link->have_session = 1;
            link->stats.handshakes++;
            link->last_data_send_ms = now_ms;
            shiro_wg_session_clear(&fresh);
            return SHIRO_OK;
        }
        if (status == SHIRO_E_SECURITY) return SHIRO_E_SECURITY;
    }
    if (!link->have_session) return SHIRO_OK;
    {
        uint8_t plain[SHIRO_WG_MAX_DATAGRAM];
        size_t plain_len = 0;
        shiro_status status = shiro_wg_open(&link->session, data, len, plain, sizeof(plain), &plain_len);
        if (status == SHIRO_E_SECURITY) return SHIRO_E_SECURITY;
        if (status != SHIRO_OK) return SHIRO_OK;
        if (plain_len > 0) {
            size_t trim = 0;
            if (shiro_ip_trim(plain, plain_len, &trim) == SHIRO_OK) {
                shiro_status queued = enqueue_packet(link, plain, trim);
                if (queued == SHIRO_OK) link->stats.packets_in++;
            }
        }
    }
    return SHIRO_OK;
}

short shiro_wg_link_events(const shiro_wg_link *link) {
    return link && !link->closed ? POLLIN : 0;
}

int shiro_wg_link_ready(const shiro_wg_link *link) {
    return link && link->have_session && !link->closed;
}

int shiro_wg_link_fd(const shiro_wg_link *link) {
    return link ? link->fd : -1;
}

shiro_status shiro_wg_link_step(shiro_wg_link *link, short revents, int64_t now_ms, char *error, size_t error_cap) {
    if (!link) return SHIRO_E_ARG;
    if (link->closed) return SHIRO_E_STATE;
    if (revents & (POLLIN | POLLERR)) {
        uint8_t packet[SHIRO_WG_MAX_DATAGRAM + 1024];
        for (;;) {
            ssize_t n = recv(link->fd, packet, sizeof(packet), MSG_DONTWAIT);
            if (n > 0) {
                shiro_status status = handle_datagram(link, packet, (size_t)n, now_ms);
                if (status == SHIRO_E_SECURITY) { set_error(error, error_cap, "the wireguard peer did not authenticate"); link->closed = 1; return SHIRO_E_SECURITY; }
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED)) break;
            if (n == 0) break;
            set_error(error, error_cap, "the wireguard socket read failed");
            link->closed = 1;
            return SHIRO_E_IO;
        }
    }
    if (link->data_sent) { link->last_data_send_ms = now_ms; link->data_sent = 0; }
    if (!link->have_session) {
        if (now_ms >= link->connect_deadline_ms) { set_error(error, error_cap, "the wireguard handshake timed out"); link->closed = 1; return SHIRO_E_TIMEOUT; }
        if (link->hs.pending && now_ms >= link->last_handshake_ms + W_HANDSHAKE_RETRY_MS) {
            if (begin_handshake(link, now_ms) != SHIRO_OK) { set_error(error, error_cap, "cannot restart the wireguard handshake"); link->closed = 1; return SHIRO_E_CRYPTO; }
        }
    } else {
        uint64_t age = shiro_wg_session_age_ms(&link->session, (uint64_t)now_ms);
        if (age >= W_REJECT_AFTER_MS) {
            clear_session(link);
            clear_handshake(link);
            link->connect_deadline_ms = now_ms + W_CONNECT_TIMEOUT_MS;
            if (begin_handshake(link, now_ms) != SHIRO_OK) { set_error(error, error_cap, "cannot start the wireguard rekey"); link->closed = 1; return SHIRO_E_CRYPTO; }
        } else if (age >= W_REKEY_AFTER_MS) {
            if (link->hs.pending) {
                if (now_ms >= link->last_handshake_ms + W_HANDSHAKE_RETRY_MS &&
                    begin_handshake(link, now_ms) != SHIRO_OK) { set_error(error, error_cap, "cannot restart the wireguard rekey"); link->closed = 1; return SHIRO_E_CRYPTO; }
            } else if (begin_handshake(link, now_ms) != SHIRO_OK) {
                set_error(error, error_cap, "cannot start the wireguard rekey");
                link->closed = 1;
                return SHIRO_E_CRYPTO;
            }
        }
        if (link->have_session && now_ms >= link->last_data_send_ms + W_KEEPALIVE_MS) {
            uint8_t datagram[SHIRO_WG_MAX_DATAGRAM];
            size_t length = 0;
            if (shiro_wg_seal(&link->session, NULL, 0, datagram, sizeof(datagram), &length) == SHIRO_OK) {
                int send_error = 0;
                (void)send_datagram(link, datagram, length, &send_error);
                link->last_data_send_ms = now_ms;
            }
        }
    }
    return SHIRO_OK;
}

static int send_sealed(shiro_wg_link *link, const uint8_t *packet, size_t len, size_t *sealed_len) {
    uint8_t datagram[SHIRO_WG_MAX_DATAGRAM];
    size_t length = 0;
    shiro_status status = shiro_wg_seal(&link->session, packet, len, datagram, sizeof(datagram), &length);
    if (status != SHIRO_OK) return -1;
    *sealed_len = length;
    return send_datagram(link, datagram, length, NULL);
}

shiro_status shiro_wg_link_send_packet(shiro_wg_link *link, const uint8_t *packet, size_t len) {
    size_t sealed = 0;
    int sent;
    if (!link || !packet || !len) return SHIRO_E_ARG;
    if (!shiro_wg_link_ready(link)) return SHIRO_E_STATE;
    if (len > SHIRO_WG_MAX_PLAIN) return SHIRO_E_LIMIT;
    sent = send_sealed(link, packet, len, &sealed);
    if (sent < 0) return SHIRO_E_SECURITY;
    if (sent == 0) return SHIRO_E_LIMIT;
    link->stats.packets_out++;
    link->data_sent = 1;
    return SHIRO_OK;
}

shiro_status shiro_wg_link_pop_packet(shiro_wg_link *link, uint8_t *packet, size_t cap, size_t *len) {
    if (len) *len = 0;
    if (!link || !packet || !len) return SHIRO_E_ARG;
    if (link->rx_count == 0) return SHIRO_E_NOTFOUND;
    if (link->rx_len[link->rx_head] > cap) return SHIRO_E_LIMIT;
    memcpy(packet, link->rx[link->rx_head], link->rx_len[link->rx_head]);
    *len = link->rx_len[link->rx_head];
    link->rx_head = (link->rx_head + 1) % SHIRO_WG_LINK_RX_SLOTS;
    link->rx_count--;
    return SHIRO_OK;
}

void shiro_wg_link_get_stats(const shiro_wg_link *link, shiro_wg_link_stats *stats) {
    if (stats) *stats = link ? link->stats : (shiro_wg_link_stats){0};
}

void shiro_wg_link_close(shiro_wg_link *link) {
    if (!link) return;
    if (link->fd >= 0) close(link->fd);
    shiro_wg_handshake_clear(&link->hs);
    shiro_wg_session_clear(&link->session);
    shiro_wipe(&link->config, sizeof(link->config));
    free(link);
}
