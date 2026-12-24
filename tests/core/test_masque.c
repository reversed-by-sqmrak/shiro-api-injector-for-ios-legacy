#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "test_util.h"
#include "shiro_cert.h"
#include "shiro_masque.h"
#include "shiro_time.h"
#include "shiro_varint.h"

typedef struct server_state {
    int listen_fd;
    pthread_mutex_t lock;
    int seen_client;
    int error;
    uint8_t cert_der[2048];
    size_t cert_len;
    uint8_t key_der[512];
    size_t key_len;
    uint8_t client_packet[20];
    uint8_t server_packet[20];
} server_state;

static int select_h2(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                     const unsigned char *in, unsigned int inlen, void *argument) {
    static const unsigned char h2[] = {2, 'h', '2'};
    (void)ssl;
    (void)argument;
    if (SSL_select_next_proto((unsigned char **)out, outlen, h2, sizeof(h2), in, inlen) == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static void frame(unsigned char *out, size_t *length, uint8_t type, uint8_t flags,
                  uint32_t stream, const unsigned char *payload, size_t payload_len) {
    size_t offset = *length;
    out[offset++] = (unsigned char)(payload_len >> 16);
    out[offset++] = (unsigned char)(payload_len >> 8);
    out[offset++] = (unsigned char)payload_len;
    out[offset++] = type;
    out[offset++] = flags;
    out[offset++] = (unsigned char)(stream >> 24);
    out[offset++] = (unsigned char)(stream >> 16);
    out[offset++] = (unsigned char)(stream >> 8);
    out[offset++] = (unsigned char)stream;
    if (payload_len) memcpy(out + offset, payload, payload_len);
    *length = offset + payload_len;
}

static int contains(const uint8_t *haystack, size_t hay_len, const uint8_t *needle, size_t needle_len) {
    size_t i;
    if (needle_len == 0 || hay_len < needle_len) return 0;
    for (i = 0; i + needle_len <= hay_len; ++i) {
        if (memcmp(haystack + i, needle, needle_len) == 0) return 1;
    }
    return 0;
}

static void set_failure(server_state *state, const char *text) {
    pthread_mutex_lock(&state->lock);
    state->error = 1;
    pthread_mutex_unlock(&state->lock);
    fprintf(stderr, "masque server: %s\n", text);
}

static void *server_thread(void *context) {
    server_state *state = context;
    int fd = -1;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    X509 *cert = NULL;
    EVP_PKEY *key = NULL;
    const unsigned char *cursor;
    unsigned char preface[24];
    unsigned char frames[4096];
    size_t frames_len = 0;
    int got = 0;
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { set_failure(state, "cannot create the tls server context"); goto done; }
    cursor = state->cert_der;
    cert = d2i_X509(NULL, &cursor, (long)state->cert_len);
    cursor = state->key_der;
    key = d2i_AutoPrivateKey(NULL, &cursor, (long)state->key_len);
    if (!cert || !key || SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, key) != 1) {
        set_failure(state, "cannot load the server identity");
        goto done;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, select_h2, NULL);
    fd = accept(state->listen_fd, NULL, NULL);
    if (fd < 0) { set_failure(state, "accept failed"); goto done; }
    ssl = SSL_new(ctx);
    if (!ssl) { set_failure(state, "cannot create the server ssl"); goto done; }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) { set_failure(state, "tls accept failed"); goto done; }
    while (got < (int)sizeof(preface)) {
        int n = SSL_read(ssl, preface + got, (int)sizeof(preface) - got);
        if (n <= 0) { set_failure(state, "the client preface was not read"); goto done; }
        got += n;
    }
    {
        unsigned char capsule[32];
        size_t capsule_len = 0;
        unsigned char data[64];
        size_t data_len = 0, frame_len = 0;
        capsule_len += shiro_varint_put(capsule + capsule_len, sizeof(capsule) - capsule_len, 0);
        capsule_len += shiro_varint_put(capsule + capsule_len, sizeof(capsule) - capsule_len, sizeof(state->server_packet));
        memcpy(capsule + capsule_len, state->server_packet, sizeof(state->server_packet));
        capsule_len += sizeof(state->server_packet);
        frame(frames, &frame_len, 4, 0, 0, NULL, 0);
        frame(frames, &frame_len, 1, 4, 1, (const unsigned char *)"\x88", 1);
        frame(frames, &frame_len, 0, 0, 1, capsule, capsule_len);
        if (SSL_write(ssl, frames, (int)frame_len) != (int)frame_len) {
            set_failure(state, "cannot write the response");
            goto done;
        }
        (void)data; (void)data_len;
    }
    for (;;) {
        int n;
        if (frames_len == sizeof(frames)) {
            set_failure(state, "client data is too large");
            goto done;
        }
        n = SSL_read(ssl, frames + frames_len, (int)(sizeof(frames) - frames_len));
        if (n <= 0) { set_failure(state, "the client closed before the packet arrived"); goto done; }
        frames_len += (size_t)n;
        if (contains(frames, frames_len, state->client_packet, sizeof(state->client_packet))) {
            pthread_mutex_lock(&state->lock);
            state->seen_client = 1;
            pthread_mutex_unlock(&state->lock);
            break;
        }
    }
    ERR_clear_error();
done:
    if (ssl) SSL_free(ssl);
    if (fd >= 0) close(fd);
    X509_free(cert);
    EVP_PKEY_free(key);
    SSL_CTX_free(ctx);
    ERR_clear_error();
    return NULL;
}

static char *public_pem(const uint8_t *der, size_t length) {
    const unsigned char *cursor = der;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &cursor, (long)length);
    BIO *bio = BIO_new(BIO_s_mem());
    BUF_MEM *memory = NULL;
    char *text = NULL;
    if (key && bio && PEM_write_bio_PUBKEY(bio, key) == 1) {
        BIO_get_mem_ptr(bio, &memory);
        if (memory && memory->length) {
            text = malloc(memory->length + 1);
            if (text) { memcpy(text, memory->data, memory->length); text[memory->length] = '\0'; }
        }
    }
    BIO_free(bio);
    EVP_PKEY_free(key);
    return text;
}

static void poll_client(shiro_masque *masque, int timeout_ms, char *error, size_t error_cap) {
    int64_t deadline = shiro_now_ms() + timeout_ms;
    for (;;) {
        struct pollfd descriptor;
        short events;
        int rc;
        if (shiro_now_ms() >= deadline) { fprintf(stderr, "masque client: timeout\n"); exit(1); }
        events = shiro_masque_events(masque);
        descriptor.fd = shiro_masque_fd(masque);
        descriptor.events = events;
        descriptor.revents = 0;
        rc = poll(&descriptor, 1, 100);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) { fprintf(stderr, "masque client: poll failed\n"); exit(1); }
        if (shiro_masque_step(masque, rc > 0 ? descriptor.revents : 0, shiro_now_ms(), error, error_cap) != SHIRO_OK) {
            fprintf(stderr, "masque client: %s\n", error);
            exit(1);
        }
        return;
    }
}

int main(void) {
    server_state state;
    pthread_t thread;
    socklen_t length;
    struct sockaddr_in address;
    shiro_profile profile;
    uint8_t server_private[512], server_public[512], server_cert[2048];
    size_t server_private_len = 0, server_public_len = 0, server_cert_len = 0;
    uint8_t client_private[512], client_public[512];
    size_t client_private_len = 0, client_public_len = 0;
    char *pem = NULL;
    shiro_masque *masque = NULL;
    char error[512] = "";
    int i;
    memset(&state, 0, sizeof(state));
    state.listen_fd = -1;
    pthread_mutex_init(&state.lock, NULL);
    signal(SIGPIPE, SIG_IGN);
    for (i = 0; i < 20; ++i) {
        state.server_packet[i] = (uint8_t)(0x70 + i);
        state.client_packet[i] = (uint8_t)(0x30 + i);
    }
    state.server_packet[0] = state.client_packet[0] = 0x45;
    state.server_packet[2] = state.client_packet[2] = 0;
    state.server_packet[3] = state.client_packet[3] = 20;
    CHECK_INT(shiro_cert_ec_generate(server_private, sizeof(server_private), &server_private_len,
                                     server_public, sizeof(server_public), &server_public_len), SHIRO_OK);
    CHECK_INT(shiro_cert_ec_self_signed(server_private, server_private_len, server_cert, sizeof(server_cert), &server_cert_len), SHIRO_OK);
    CHECK_INT(shiro_cert_ec_generate(client_private, sizeof(client_private), &client_private_len,
                                     client_public, sizeof(client_public), &client_public_len), SHIRO_OK);
    pem = public_pem(server_public, server_public_len);
    CHECK(pem != NULL);
    memcpy(state.cert_der, server_cert, server_cert_len);
    state.cert_len = server_cert_len;
    memcpy(state.key_der, server_private, server_private_len);
    state.key_len = server_private_len;
    state.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(state.listen_fd >= 0);
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    CHECK(bind(state.listen_fd, (struct sockaddr *)&address, sizeof(address)) == 0);
    CHECK(listen(state.listen_fd, 1) == 0);
    length = sizeof(address);
    CHECK(getsockname(state.listen_fd, (struct sockaddr *)&address, &length) == 0);
    CHECK(pthread_create(&thread, NULL, server_thread, &state) == 0);
    memset(&profile, 0, sizeof(profile));
    CHECK_INT(shiro_profile_name_set(&profile, "local masque"), SHIRO_OK);
    profile.kind = SHIRO_PROFILE_MASQUE;
    profile.is_warp = 1;
    profile.mtu = 1280;
    profile.endpoint_port_count = 1;
    profile.endpoint_ports[0] = address.sin_port;
    snprintf(profile.endpoint_host, sizeof(profile.endpoint_host), "127.0.0.1");
    profile.address4[0][0] = 172; profile.address4[0][1] = 16; profile.address4[0][2] = 0; profile.address4[0][3] = 2;
    profile.address4_count = 1;
    snprintf(profile.dns[0], sizeof(profile.dns[0]), "1.1.1.1");
    profile.dns_count = 1;
    snprintf(profile.server_name, sizeof(profile.server_name), "localhost");
    snprintf(profile.authority, sizeof(profile.authority), "cloudflareaccess.com");
    snprintf(profile.path, sizeof(profile.path), "/");
    snprintf(profile.peer_pem, sizeof(profile.peer_pem), "%s", pem);
    memcpy(profile.ec_private, client_private, client_private_len);
    profile.ec_private_len = client_private_len;
    free(pem);
    CHECK_INT(shiro_profile_validate(&profile), SHIRO_OK);
    CHECK_INT(shiro_masque_connect(&masque, &profile, (const uint8_t *)"\x7f\x00\x00\x01", 4, ntohs(address.sin_port), shiro_now_ms(), error, sizeof(error)), SHIRO_OK);
    while (!shiro_masque_ready(masque)) poll_client(masque, 5000, error, sizeof(error));
    {
        uint8_t received[SHIRO_MASQUE_PACKET_MAX];
        size_t received_len = 0;
        int tries;
        for (tries = 0; tries < 50; ++tries) {
            if (shiro_masque_pop_packet(masque, received, sizeof(received), &received_len) == SHIRO_OK) break;
            poll_client(masque, 1000, error, sizeof(error));
        }
        CHECK_INT(received_len, sizeof(state.server_packet));
        CHECK(memcmp(received, state.server_packet, sizeof(state.server_packet)) == 0);
    }
    CHECK_INT(shiro_masque_send_packet(masque, state.client_packet, sizeof(state.client_packet)), SHIRO_OK);
    for (i = 0; i < 200; ++i) {
        int seen;
        pthread_mutex_lock(&state.lock);
        seen = state.seen_client;
        pthread_mutex_unlock(&state.lock);
        if (seen) break;
        poll_client(masque, 1000, error, sizeof(error));
    }
    {
        int seen, error_flag;
        pthread_mutex_lock(&state.lock);
        seen = state.seen_client;
        error_flag = state.error;
        pthread_mutex_unlock(&state.lock);
        CHECK(seen);
        CHECK(!error_flag);
    }
    shiro_masque_close(masque);
    close(state.listen_fd);
    pthread_join(thread, NULL);
    pthread_mutex_destroy(&state.lock);
    puts("masque ok");
    return 0;
}
