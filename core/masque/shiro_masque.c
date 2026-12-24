#include "shiro_masque.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "shiro_bytes.h"
#include "shiro_cert.h"
#include "shiro_h2.h"
#include "shiro_ip.h"
#include "shiro_random.h"
#include "shiro_varint.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define M_TCP_CONNECTING 1
#define M_TLS_HANDSHAKE 2
#define M_H2 3
#define M_READY 4
#define M_CLOSED 5

#define M_TLS_OUT_MAX (128u * 1024u)
#define M_CAPSULE_BUFFER (SHIRO_H2_MAX_FRAME + 4096u)
#define M_CAPSULE_MAX 2048u
#define M_CONNECT_TIMEOUT_MS 15000
#define M_PING_INTERVAL_MS 30000
#define M_PING_TIMEOUT_MS 15000

struct shiro_masque {
    int fd;
    int state;
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    char server_name[SHIRO_PROFILE_SERVER_NAME_MAX];
    char authority[SHIRO_PROFILE_AUTHORITY_MAX];
    char path[SHIRO_PROFILE_PATH_MAX];
    char peer_pem[SHIRO_PROFILE_PEER_PEM_MAX];
    int64_t connect_deadline_ms;
    int64_t next_ping_ms;
    int64_t ping_sent_ms;
    int peer_eof;
    uint8_t tls_out[M_TLS_OUT_MAX];
    size_t tls_out_len;
    uint8_t capsule_in[M_CAPSULE_BUFFER];
    size_t capsule_in_len;
    uint8_t rx[SHIRO_MASQUE_RX_SLOTS][SHIRO_MASQUE_PACKET_MAX];
    uint16_t rx_len[SHIRO_MASQUE_RX_SLOTS];
    size_t rx_head;
    size_t rx_count;
    shiro_masque_stats stats;
    shiro_h2 h2;
};

static shiro_status pump(shiro_masque *m, char *error, size_t error_cap);

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static void copy_text(char *out, size_t cap, const char *text) {
    if (out && cap) snprintf(out, cap, "%s", text ? text : "");
}

shiro_status shiro_masque_connect(shiro_masque **out, const shiro_profile *profile,
                                  const uint8_t *endpoint, uint8_t endpoint_len, uint16_t port,
                                  int64_t now_ms, char *error, size_t error_cap) {
    shiro_masque *m;
    struct sockaddr_storage address;
    socklen_t address_len;
    uint8_t cert_der[2048];
    size_t cert_len = 0;
    const unsigned char *cursor;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    int flags, one = 1, rc;
    if (out) *out = NULL;
    if (error && error_cap) error[0] = '\0';
    if (!out || !profile || !endpoint || !port) return SHIRO_E_ARG;
    if (profile->kind != SHIRO_PROFILE_MASQUE || shiro_profile_validate(profile) != SHIRO_OK) return SHIRO_E_ARG;
    if (endpoint_len != 4 && endpoint_len != 16) return SHIRO_E_ARG;
    m = calloc(1, sizeof(*m));
    if (!m) return SHIRO_E_NOMEM;
    m->fd = -1;
    m->state = M_TCP_CONNECTING;
    copy_text(m->server_name, sizeof(m->server_name), profile->server_name);
    copy_text(m->authority, sizeof(m->authority), profile->authority);
    copy_text(m->path, sizeof(m->path), profile->path);
    copy_text(m->peer_pem, sizeof(m->peer_pem), profile->peer_pem);
    m->connect_deadline_ms = now_ms + M_CONNECT_TIMEOUT_MS;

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
    m->fd = socket(address.ss_family, SOCK_STREAM, 0);
    if (m->fd < 0) { set_error(error, error_cap, "cannot create the masque socket"); goto fail; }
    flags = fcntl(m->fd, F_GETFL, 0);
    if (flags >= 0) flags |= O_NONBLOCK;
    if (flags < 0 || fcntl(m->fd, F_SETFL, flags) != 0) { set_error(error, error_cap, "cannot make the masque socket non-blocking"); goto fail; }
#ifdef SO_NOSIGPIPE
    (void)setsockopt(m->fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    (void)setsockopt(m->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    rc = connect(m->fd, (struct sockaddr *)&address, address_len);
    if (rc != 0 && errno != EINPROGRESS) { set_error(error, error_cap, "cannot reach the masque endpoint"); goto fail; }
    if (rc == 0) m->state = M_TLS_HANDSHAKE;

    if (shiro_cert_ec_self_signed(profile->ec_private, profile->ec_private_len, cert_der, sizeof(cert_der), &cert_len) != SHIRO_OK) {
        set_error(error, error_cap, "cannot create the masque client certificate");
        goto fail;
    }
    cursor = cert_der;
    cert = d2i_X509(NULL, &cursor, (long)cert_len);
    cursor = profile->ec_private;
    key = d2i_AutoPrivateKey(NULL, &cursor, (long)profile->ec_private_len);
    if (!cert || !key) { set_error(error, error_cap, "cannot read the masque client key"); goto fail; }
    m->ctx = SSL_CTX_new(TLS_client_method());
    if (!m->ctx) { set_error(error, error_cap, "cannot create the tls context"); goto fail; }
    if (SSL_CTX_set_min_proto_version(m->ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_use_certificate(m->ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(m->ctx, key) != 1 ||
        SSL_CTX_check_private_key(m->ctx) != 1) {
        set_error(error, error_cap, "cannot prepare the masque tls identity");
        goto fail;
    }
    {
        static const unsigned char alpn[] = {2, 'h', '2'};
        if (SSL_CTX_set_alpn_protos(m->ctx, alpn, sizeof(alpn)) != 0) {
            set_error(error, error_cap, "cannot select h2 for tls");
            goto fail;
        }
    }
    SSL_CTX_set_options(m->ctx, SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_verify(m->ctx, SSL_VERIFY_NONE, NULL);
    m->ssl = SSL_new(m->ctx);
    if (!m->ssl) { set_error(error, error_cap, "cannot create the masque tls session"); goto fail; }
    if (SSL_set_tlsext_host_name(m->ssl, m->server_name) != 1) {
        set_error(error, error_cap, "cannot set the masque server name");
        goto fail;
    }
    m->rbio = BIO_new(BIO_s_mem());
    m->wbio = BIO_new(BIO_s_mem());
    if (!m->rbio || !m->wbio) { set_error(error, error_cap, "cannot create the masque tls buffers"); goto fail; }
    SSL_set_bio(m->ssl, m->rbio, m->wbio);
    m->rbio = NULL;
    m->wbio = NULL;
    SSL_set_connect_state(m->ssl);
    X509_free(cert);
    EVP_PKEY_free(key);
    ERR_clear_error();
    if (m->state == M_TLS_HANDSHAKE) {
        shiro_status status = pump(m, error, error_cap);
        if (status != SHIRO_OK || m->state == M_CLOSED) goto fail;
    }
    *out = m;
    return SHIRO_OK;
fail:
    X509_free(cert);
    EVP_PKEY_free(key);
    ERR_clear_error();
    shiro_masque_close(m);
    return SHIRO_E_IO;
}

static int flush_tls_out(shiro_masque *m) {
    while (m->tls_out_len > 0) {
        ssize_t n = send(m->fd, m->tls_out, m->tls_out_len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            if ((size_t)n < m->tls_out_len) memmove(m->tls_out, m->tls_out + n, m->tls_out_len - (size_t)n);
            m->tls_out_len -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return -1;
    }
    return 1;
}

static int read_socket(shiro_masque *m) {
    uint8_t buffer[16384];
    for (;;) {
        ssize_t n = recv(m->fd, buffer, sizeof(buffer), MSG_DONTWAIT);
        if (n > 0) {
            if (BIO_write(SSL_get_rbio(m->ssl), buffer, (int)n) != (int)n) return -1;
            continue;
        }
        if (n == 0) { m->peer_eof = 1; return 0; }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
}

static void pull_wbio(shiro_masque *m) {
    size_t pending;
    int n;
    if (m->tls_out_len) return;
    pending = BIO_ctrl_pending(SSL_get_wbio(m->ssl));
    if (!pending) return;
    if (pending > sizeof(m->tls_out)) pending = sizeof(m->tls_out);
    n = BIO_read(SSL_get_wbio(m->ssl), m->tls_out, (int)pending);
    if (n > 0) m->tls_out_len = (size_t)n;
}

static shiro_status verify_server(shiro_masque *m, char *error, size_t error_cap) {
    const unsigned char *protocol = NULL;
    unsigned int protocol_len = 0;
    X509 *peer;
    SSL_get0_alpn_selected(m->ssl, &protocol, &protocol_len);
    if (protocol_len != 2 || memcmp(protocol, "h2", 2) != 0) {
        set_error(error, error_cap, "the masque server did not negotiate h2");
        return SHIRO_E_SECURITY;
    }
    peer = SSL_get1_peer_certificate(m->ssl);
    if (!peer) {
        set_error(error, error_cap, "the masque server sent no certificate");
        return SHIRO_E_SECURITY;
    }
    if (!shiro_cert_pin_matches(peer, m->peer_pem) || !shiro_cert_is_current(peer)) {
        X509_free(peer);
        set_error(error, error_cap, "the masque server key does not match the device account");
        return SHIRO_E_SECURITY;
    }
    X509_free(peer);
    return SHIRO_OK;
}

static shiro_status start_h2(shiro_masque *m, char *error, size_t error_cap) {
    static const shiro_h2_header extra[] = {
        {"cf-connect-proto", "cf-connect-ip"},
        {"pq-enabled", "false"},
    };
    shiro_status status;
    shiro_h2_init(&m->h2);
    status = shiro_h2_begin(&m->h2);
    if (status != SHIRO_OK) { set_error(error, error_cap, "cannot build the masque http/2 preface"); return status; }
    status = shiro_h2_request(&m->h2, m->authority, "https", m->path, "cf-connect-ip", extra, sizeof(extra) / sizeof(extra[0]));
    if (status != SHIRO_OK) { set_error(error, error_cap, "cannot build the masque connect request"); return status; }
    return SHIRO_OK;
}

static shiro_status enqueue_packet(shiro_masque *m, const uint8_t *packet, size_t len) {
    size_t slot;
    if (len == 0 || len > SHIRO_MASQUE_PACKET_MAX) return SHIRO_E_LIMIT;
    if (m->rx_count >= SHIRO_MASQUE_RX_SLOTS) {
        m->stats.rx_dropped++;
        return SHIRO_E_LIMIT;
    }
    slot = (m->rx_head + m->rx_count) % SHIRO_MASQUE_RX_SLOTS;
    memcpy(m->rx[slot], packet, len);
    m->rx_len[slot] = (uint16_t)len;
    m->rx_count++;
    return SHIRO_OK;
}

static shiro_status handle_capsule(shiro_masque *m, uint64_t type, const uint8_t *payload, size_t len) {
    if (type == 0) {
        size_t trim = 0;
        if (shiro_ip_trim(payload, len, &trim) != SHIRO_OK) return SHIRO_E_MALFORMED;
        return enqueue_packet(m, payload, trim);
    }
    /* address assignment, address request and route advertisement are all
       valid capsules the profile already knows how to use. unknown types are
       skipped as rfc 9297 requires */
    return SHIRO_OK;
}

static shiro_status feed_capsules(shiro_masque *m, const uint8_t *bytes, size_t len) {
    if (len > sizeof(m->capsule_in) - m->capsule_in_len) return SHIRO_E_LIMIT;
    memcpy(m->capsule_in + m->capsule_in_len, bytes, len);
    m->capsule_in_len += len;
    for (;;) {
        size_t pos = 0;
        uint64_t type, length;
        shiro_status status = shiro_varint_get(m->capsule_in, m->capsule_in_len, &pos, &type);
        if (status != SHIRO_OK) {
            if (m->capsule_in_len == 0) return SHIRO_E_MALFORMED;
            break;
        }
        status = shiro_varint_get(m->capsule_in, m->capsule_in_len, &pos, &length);
        if (status != SHIRO_OK) break;
        if (length > M_CAPSULE_MAX) return SHIRO_E_LIMIT;
        if (length > m->capsule_in_len - pos) break;
        status = handle_capsule(m, type, m->capsule_in + pos, (size_t)length);
        if (status == SHIRO_E_LIMIT && type == 0) { /* receive queue full, the packet is dropped */ }
        else if (status != SHIRO_OK) return status;
        pos += (size_t)length;
        memmove(m->capsule_in, m->capsule_in + pos, m->capsule_in_len - pos);
        m->capsule_in_len -= pos;
    }
    return SHIRO_OK;
}

static void h2_data(void *context, const uint8_t *bytes, size_t length);

static shiro_status read_plaintext(shiro_masque *m, char *error, size_t error_cap) {
    uint8_t buffer[16384];
    for (;;) {
        int n = SSL_read(m->ssl, buffer, (int)sizeof(buffer));
        if (n > 0) {
            shiro_status status = shiro_h2_process(&m->h2, buffer, (size_t)n, h2_data, m);
            if (status != SHIRO_OK) { set_error(error, error_cap, "the masque stream is malformed"); return status; }
            if (shiro_h2_status(&m->h2) >= 300) {
                if (error && error_cap) snprintf(error, error_cap, "the masque proxy answered %d", shiro_h2_status(&m->h2));
                return SHIRO_E_RPC;
            }
            if (shiro_h2_closed(&m->h2)) { set_error(error, error_cap, "the masque stream closed"); return SHIRO_E_EOF; }
            if (shiro_h2_ready(&m->h2) && m->state != M_READY) {
                m->state = M_READY;
                m->next_ping_ms = 0;
            }
            continue;
        }
        if (n == 0) {
            set_error(error, error_cap, "the masque stream closed");
            return SHIRO_E_EOF;
        }
        {
            int ssl_error = SSL_get_error(m->ssl, n);
            if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) return SHIRO_OK;
            if (ssl_error == SSL_ERROR_ZERO_RETURN) { set_error(error, error_cap, "the masque stream closed"); return SHIRO_E_EOF; }
            if (ssl_error == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SHIRO_OK;
            set_error(error, error_cap, "the masque tls stream failed");
            return SHIRO_E_IO;
        }
    }
}

static shiro_status write_plaintext(shiro_masque *m, char *error, size_t error_cap) {
    for (;;) {
        size_t length = 0;
        const uint8_t *bytes;
        int n;
        if (m->tls_out_len) return SHIRO_OK;
        bytes = shiro_h2_output(&m->h2, &length);
        if (!length) return SHIRO_OK;
        if (length > 16384u) length = 16384u;
        n = SSL_write(m->ssl, bytes, (int)length);
        if (n > 0) {
            shiro_h2_consume(&m->h2, (size_t)n);
            m->stats.bytes_out += (uint64_t)n;
            pull_wbio(m);
            if (m->tls_out_len && flush_tls_out(m) == 0) return SHIRO_OK;
            continue;
        }
        {
            int ssl_error = SSL_get_error(m->ssl, n);
            if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) {
                pull_wbio(m);
                return SHIRO_OK;
            }
            set_error(error, error_cap, "the masque tls write failed");
            return SHIRO_E_IO;
        }
    }
}

static shiro_status pump(shiro_masque *m, char *error, size_t error_cap) {
    size_t round;
    for (round = 0; round < 16u; ++round) {
        if (m->tls_out_len) {
            int sent = flush_tls_out(m);
            if (sent < 0) { set_error(error, error_cap, "the masque socket write failed"); return SHIRO_E_IO; }
            if (sent == 0) return SHIRO_OK;
        }
        if (m->state == M_TLS_HANDSHAKE) {
            int result;
            pull_wbio(m);
            if (m->tls_out_len) continue;
            result = SSL_do_handshake(m->ssl);
            if (result == 1) {
                shiro_status status = verify_server(m, error, error_cap);
                if (status != SHIRO_OK) return status;
                status = start_h2(m, error, error_cap);
                if (status != SHIRO_OK) return status;
                m->state = M_H2;
                continue;
            }
            {
                int ssl_error = SSL_get_error(m->ssl, result);
                if (ssl_error == SSL_ERROR_WANT_READ) return SHIRO_OK;
                if (ssl_error == SSL_ERROR_WANT_WRITE) { pull_wbio(m); continue; }
                set_error(error, error_cap, "the masque tls handshake failed");
                return SHIRO_E_IO;
            }
        }
        if (m->state == M_H2 || m->state == M_READY) {
            shiro_status status = read_plaintext(m, error, error_cap);
            if (status != SHIRO_OK) return status;
            pull_wbio(m);
            if (m->tls_out_len) continue;
            status = write_plaintext(m, error, error_cap);
            if (status != SHIRO_OK) return status;
            if (m->tls_out_len) continue;
            if (m->state == M_H2) return SHIRO_OK;
            if (m->h2.ping_acknowledged) m->h2.ping_acknowledged = 0;
            return SHIRO_OK;
        }
        return SHIRO_OK;
    }
    return SHIRO_OK;
}

static void h2_data(void *context, const uint8_t *bytes, size_t length) {
    shiro_masque *m = context;
    if (feed_capsules(m, bytes, length) != SHIRO_OK) {
        /* a malformed capsule ends the stream on the next step; the h2 layer
           does not provide an error callback, so mark the object closed and
           let the owner see it through the state */
        m->state = M_CLOSED;
    }
}

short shiro_masque_events(const shiro_masque *m) {
    short events = 0;
    if (!m || m->state == M_CLOSED) return 0;
    if (m->state != M_TCP_CONNECTING) events |= POLLIN;
    if (m->state == M_TCP_CONNECTING || m->tls_out_len) events |= POLLOUT;
    return events;
}

int shiro_masque_ready(const shiro_masque *m) {
    return m && m->state == M_READY;
}

int shiro_masque_fd(const shiro_masque *m) {
    return m ? m->fd : -1;
}

const char *shiro_masque_state_name(const shiro_masque *m) {
    if (!m) return "closed";
    switch (m->state) {
    case M_TCP_CONNECTING: return "tcp";
    case M_TLS_HANDSHAKE: return "tls";
    case M_H2: return "h2";
    case M_READY: return "ready";
    case M_CLOSED: return "closed";
    default: return "unknown";
    }
}

shiro_status shiro_masque_step(shiro_masque *m, short revents, int64_t now_ms, char *error, size_t error_cap) {
    shiro_status status;
    if (!m) return SHIRO_E_ARG;
    if (error && error_cap) error[0] = '\0';
    if (m->state == M_CLOSED) { set_error(error, error_cap, "the masque connection is closed"); return SHIRO_E_STATE; }
    if (m->state == M_TCP_CONNECTING) {
        int so_error = 0;
        socklen_t so_len = sizeof(so_error);
        if (!(revents & (POLLOUT | POLLERR | POLLHUP))) return SHIRO_OK;
        if (getsockopt(m->fd, SOL_SOCKET, SO_ERROR, &so_error, &so_len) != 0 || so_error != 0) {
            set_error(error, error_cap, "cannot reach the masque endpoint");
            m->state = M_CLOSED;
            return SHIRO_E_IO;
        }
        m->state = M_TLS_HANDSHAKE;
    }
    if (m->state != M_TCP_CONNECTING && (revents & POLLIN)) {
        if (read_socket(m) != 0) { set_error(error, error_cap, "the masque socket read failed"); m->state = M_CLOSED; return SHIRO_E_IO; }
    }
    if (revents & POLLOUT) {
        int sent = flush_tls_out(m);
        if (sent < 0) { set_error(error, error_cap, "the masque socket write failed"); m->state = M_CLOSED; return SHIRO_E_IO; }
    }
    if (m->state == M_TLS_HANDSHAKE && revents & POLLIN) {
        /* the handshake is driven from pump after the bytes reach rbio */
    }
    status = pump(m, error, error_cap);
    if (status != SHIRO_OK) { m->state = M_CLOSED; return status; }
    if (m->state == M_READY) {
        if (!m->h2.ping_inflight && !m->next_ping_ms) m->next_ping_ms = now_ms + M_PING_INTERVAL_MS;
        if (m->h2.ping_inflight && now_ms >= m->ping_sent_ms + M_PING_TIMEOUT_MS) {
            set_error(error, error_cap, "the masque keepalive timed out");
            m->state = M_CLOSED;
            return SHIRO_E_TIMEOUT;
        }
        if (!m->h2.ping_inflight && now_ms >= m->next_ping_ms) {
            uint8_t payload[8];
            if (shiro_random(payload, sizeof(payload)) == SHIRO_OK && shiro_h2_ping(&m->h2, payload) == SHIRO_OK) {
                m->ping_sent_ms = now_ms;
                m->next_ping_ms = now_ms + M_PING_INTERVAL_MS;
            }
            status = write_plaintext(m, error, error_cap);
            if (status != SHIRO_OK) { m->state = M_CLOSED; return status; }
        }
    } else if (now_ms >= m->connect_deadline_ms) {
        set_error(error, error_cap, "the masque connection timed out");
        m->state = M_CLOSED;
        return SHIRO_E_TIMEOUT;
    }
    if (m->state == M_CLOSED) {
        set_error(error, error_cap, "the masque connection closed");
        return SHIRO_E_EOF;
    }
    return SHIRO_OK;
}

shiro_status shiro_masque_send_packet(shiro_masque *m, const uint8_t *packet, size_t len) {
    uint8_t capsule[SHIRO_MASQUE_PACKET_MAX + 16];
    size_t offset = 0, header = 0;
    shiro_status status;
    if (!m || !packet || !len) return SHIRO_E_ARG;
    if (m->state != M_READY) return SHIRO_E_STATE;
    if (len > SHIRO_MASQUE_PACKET_MAX) return SHIRO_E_LIMIT;
    header = shiro_varint_put(capsule + offset, sizeof(capsule) - offset, 0);
    if (!header) return SHIRO_E_LIMIT;
    offset += header;
    header = shiro_varint_put(capsule + offset, sizeof(capsule) - offset, len);
    if (!header) return SHIRO_E_LIMIT;
    offset += header;
    if (len > sizeof(capsule) - offset) return SHIRO_E_LIMIT;
    memcpy(capsule + offset, packet, len);
    offset += len;
    status = shiro_h2_send_data(&m->h2, capsule, offset);
    if (status == SHIRO_OK) m->stats.packets_out++;
    else if (status == SHIRO_E_LIMIT) m->stats.tx_dropped++;
    return status;
}

shiro_status shiro_masque_pop_packet(shiro_masque *m, uint8_t *packet, size_t cap, size_t *len) {
    if (len) *len = 0;
    if (!m || !packet || !len) return SHIRO_E_ARG;
    if (m->rx_count == 0) return SHIRO_E_NOTFOUND;
    if (m->rx_len[m->rx_head] > cap) return SHIRO_E_LIMIT;
    memcpy(packet, m->rx[m->rx_head], m->rx_len[m->rx_head]);
    *len = m->rx_len[m->rx_head];
    m->rx_head = (m->rx_head + 1) % SHIRO_MASQUE_RX_SLOTS;
    m->rx_count--;
    m->stats.packets_in++;
    return SHIRO_OK;
}

void shiro_masque_get_stats(const shiro_masque *m, shiro_masque_stats *stats) {
    if (stats) *stats = m ? m->stats : (shiro_masque_stats){0};
}

void shiro_masque_close(shiro_masque *m) {
    if (!m) return;
    if (m->fd >= 0) close(m->fd);
    if (m->ssl) SSL_free(m->ssl);
    if (m->ctx) SSL_CTX_free(m->ctx);
    ERR_clear_error();
    shiro_wipe(m, sizeof(*m));
    free(m);
}
