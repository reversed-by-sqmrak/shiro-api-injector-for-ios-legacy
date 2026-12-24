#include <string.h>

#include "test_util.h"
#include "shiro_blake2s.h"
#include "shiro_bytes.h"
#include "shiro_crypto.h"
#include "shiro_wg.h"

static void hash2(uint8_t out[32], const void *a, size_t alen, const void *b, size_t blen) {
    shiro_blake2s_ctx ctx;
    shiro_blake2s_init(&ctx, 32, NULL, 0);
    if (alen) shiro_blake2s_update(&ctx, a, alen);
    if (blen) shiro_blake2s_update(&ctx, b, blen);
    shiro_blake2s_final(&ctx, out);
}

static void kdf(uint8_t *o1, uint8_t *o2, uint8_t *o3, const uint8_t key[32], const void *input, size_t len) {
    uint8_t prk[32], t1[32], t2[32], t3[32], buffer[33];
    shiro_blake2s_hmac(prk, key, 32, input, len);
    buffer[0] = 1;
    shiro_blake2s_hmac(t1, prk, 32, buffer, 1);
    memcpy(buffer, t1, 32);
    buffer[32] = 2;
    shiro_blake2s_hmac(t2, prk, 32, buffer, 33);
    memcpy(buffer, t2, 32);
    buffer[32] = 3;
    shiro_blake2s_hmac(t3, prk, 32, buffer, 33);
    if (o1) memcpy(o1, t1, 32);
    if (o2) memcpy(o2, t2, 32);
    if (o3) memcpy(o3, t3, 32);
    shiro_wipe(prk, sizeof(prk));
    shiro_wipe(t1, sizeof(t1));
    shiro_wipe(t2, sizeof(t2));
    shiro_wipe(t3, sizeof(t3));
    shiro_wipe(buffer, sizeof(buffer));
}

typedef struct capture {
    uint8_t packet[2048];
    size_t length;
    int count;
} capture;

static void capture_emit(void *context, const uint8_t *data, size_t length) {
    capture *c = context;
    if (c->count == 0) {
        memcpy(c->packet, data, length);
        c->length = length;
    }
    c->count++;
}

static void data_nonce(uint8_t nonce[12], uint64_t counter) {
    memset(nonce, 0, 4);
    shiro_put_u64le(nonce + 4, counter);
}

static void responder_response(const uint8_t client_ephemeral[32], const uint8_t client_static[32],
                               const uint8_t server_ephemeral_private[32], const uint8_t server_static_private[32],
                               const uint8_t initiation[148], uint32_t server_index, uint8_t response[92],
                               uint8_t server_recv[32], uint8_t server_send[32]) {
    static const char construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    static const char identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
    uint8_t chain[32], hash[32], shared[32], key[32], nonce[12], empty[1], tag[16], tau[32];
    uint8_t server_static_public[32], server_ephemeral_public[32], mac_key[32], mac[16], plain[32], stamp[12];
    int i;
    shiro_x25519_public(server_static_private, server_static_public);
    hash2(chain, construction, sizeof(construction) - 1, NULL, 0);
    hash2(hash, chain, 32, identifier, sizeof(identifier) - 1);
    hash2(hash, hash, 32, server_static_public, 32);
    kdf(chain, NULL, NULL, chain, initiation + 8, 32);
    hash2(hash, hash, 32, initiation + 8, 32);
    CHECK(shiro_x25519_shared(server_static_private, client_ephemeral, shared) == SHIRO_OK);
    kdf(chain, key, NULL, chain, shared, 32);
    memset(nonce, 0, sizeof(nonce));
    CHECK(shiro_chacha20poly1305_open(key, nonce, hash, 32, initiation + 40, 32, plain, initiation + 72) == SHIRO_OK);
    CHECK(memcmp(plain, client_static, 32) == 0);
    hash2(hash, hash, 32, initiation + 40, 48);
    CHECK(shiro_x25519_shared(server_static_private, client_static, shared) == SHIRO_OK);
    kdf(chain, key, NULL, chain, shared, 32);
    CHECK(shiro_chacha20poly1305_open(key, nonce, hash, 32, initiation + 88, 12, stamp, initiation + 100) == SHIRO_OK);
    hash2(hash, hash, 32, initiation + 88, 28);
    shiro_x25519_public(server_ephemeral_private, server_ephemeral_public);
    kdf(chain, NULL, NULL, chain, server_ephemeral_public, 32);
    hash2(hash, hash, 32, server_ephemeral_public, 32);
    CHECK(shiro_x25519_shared(server_ephemeral_private, client_ephemeral, shared) == SHIRO_OK);
    kdf(chain, NULL, NULL, chain, shared, 32);
    CHECK(shiro_x25519_shared(server_ephemeral_private, client_static, shared) == SHIRO_OK);
    kdf(chain, NULL, NULL, chain, shared, 32);
    {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        kdf(chain, tau, key, chain, zero, 32);
    }
    hash2(hash, hash, 32, tau, 32);
    CHECK(shiro_chacha20poly1305_seal(key, nonce, hash, 32, empty, 0, empty, tag) == SHIRO_OK);
    hash2(hash, hash, 32, tag, 16);
    kdf(server_recv, server_send, NULL, chain, NULL, 0);
    memset(response, 0, 92);
    shiro_put_u32le(response, 2);
    shiro_put_u32le(response + 4, server_index);
    shiro_put_u32le(response + 8, shiro_get_u32le(initiation + 4));
    memcpy(response + 12, server_ephemeral_public, 32);
    memcpy(response + 44, tag, 16);
    hash2(mac_key, "mac1----", 8, client_static, 32);
    CHECK(shiro_blake2s(mac, 16, mac_key, 32, response, 60) == SHIRO_OK);
    memcpy(response + 60, mac, 16);
    (void)i;
}

typedef struct capture_all {
    uint8_t packets[8][2048];
    size_t lengths[8];
    int count;
} capture_all;

static void capture_all_emit(void *context, const uint8_t *data, size_t length) {
    capture_all *c = context;
    if (c->count < 8 && length <= 2048) {
        memcpy(c->packets[c->count], data, length);
        c->lengths[c->count] = length;
    }
    c->count++;
}

static void check_amnezia_framing(void) {
    uint8_t private[32], public[32], peer_private[32], peer_public[32];
    shiro_wg_config config;
    shiro_wg_handshake handshake;
    capture_all captured;
    size_t i;
    for (i = 0; i < 32; ++i) {
        private[i] = (uint8_t)(i + 1);
        peer_private[i] = (uint8_t)(i + 41);
    }
    CHECK(shiro_x25519_public(private, public) == SHIRO_OK);
    CHECK(shiro_x25519_public(peer_private, peer_public) == SHIRO_OK);
    memset(&config, 0, sizeof(config));
    memcpy(config.private_key, private, 32);
    memcpy(config.peer_public, peer_public, 32);
    config.junk_count = 2;
    config.junk_min = 4;
    config.junk_max = 6;
    config.s1 = 3;
    config.h1 = 0x11223344u;
    config.h2 = 0x55667788u;
    config.h4 = 0x99aabbccu;
    config.signature[0] = "<b 0x0102><r 8>";
    config.signature[1] = "<t>";
    memset(&captured, 0, sizeof(captured));
    CHECK_INT(shiro_wg_config_check(&config), SHIRO_OK);
    CHECK_INT(shiro_wg_handshake_begin(&handshake, &config, 1700000000, 123456789, capture_all_emit, &captured), SHIRO_OK);
    CHECK_INT(captured.count, 5);
    CHECK_INT(captured.lengths[0], 10);
    CHECK_INT(captured.lengths[1], 4);
    CHECK(captured.lengths[2] >= 4 && captured.lengths[2] <= 6);
    CHECK(captured.lengths[3] >= 4 && captured.lengths[3] <= 6);
    CHECK_INT(captured.lengths[4], 3 + 148);
    CHECK_INT(shiro_get_u32le(captured.packets[4] + 3), 0x11223344u);
    config.s1 = 1025;
    CHECK_INT(shiro_wg_config_check(&config), SHIRO_E_ARG);
    shiro_wg_handshake_clear(&handshake);
}

int main(void) {
    uint8_t client_private[32], client_public[32], server_private[32], server_public[32];
    uint8_t server_ephemeral_private[32];
    uint8_t response[92], nonce[12];
    uint8_t server_recv[32], server_send[32];
    shiro_wg_config config;
    shiro_wg_handshake handshake, bad;
    shiro_wg_session session;
    capture captured;
    size_t i, out_len = 0;
    uint8_t packet[24], datagram[SHIRO_WG_MAX_DATAGRAM], opened[SHIRO_WG_MAX_DATAGRAM];
    for (i = 0; i < 32; ++i) {
        client_private[i] = (uint8_t)(1 + i);
        server_private[i] = (uint8_t)(80 + i);
        server_ephemeral_private[i] = (uint8_t)(160 + i);
    }
    CHECK(shiro_x25519_public(client_private, client_public) == SHIRO_OK);
    CHECK(shiro_x25519_public(server_private, server_public) == SHIRO_OK);
    memset(&config, 0, sizeof(config));
    memcpy(config.private_key, client_private, 32);
    memcpy(config.peer_public, server_public, 32);
    memset(&captured, 0, sizeof(captured));
    CHECK_INT(shiro_wg_handshake_begin(&handshake, &config, 1700000000, 123456789, capture_emit, &captured), SHIRO_OK);
    CHECK_INT(captured.count, 1);
    CHECK_INT(captured.length, 148);
    CHECK_INT(shiro_get_u32le(captured.packet), 1);
    responder_response(captured.packet + 8, client_public, server_ephemeral_private, server_private,
                       captured.packet, 0x12345678u, response, server_recv, server_send);
    bad = handshake;
    CHECK_INT(shiro_wg_handshake_finish(&bad, response, sizeof(response) - 1, 5000, &session), SHIRO_E_MALFORMED);
    bad = handshake;
    {
        uint8_t wrong[92];
        memcpy(wrong, response, sizeof(wrong));
        wrong[0] = 7;
        CHECK_INT(shiro_wg_handshake_finish(&bad, wrong, sizeof(wrong), 5000, &session), SHIRO_E_MALFORMED);
    }
    bad = handshake;
    {
        uint8_t wrong[92];
        memcpy(wrong, response, sizeof(wrong));
        shiro_put_u32le(wrong + 8, shiro_get_u32le(wrong + 8) + 1);
        CHECK_INT(shiro_wg_handshake_finish(&bad, wrong, sizeof(wrong), 5000, &session), SHIRO_E_MALFORMED);
    }
    bad = handshake;
    {
        uint8_t wrong[92];
        memcpy(wrong, response, sizeof(wrong));
        wrong[50] ^= 1;
        CHECK_INT(shiro_wg_handshake_finish(&bad, wrong, sizeof(wrong), 5000, &session), SHIRO_E_SECURITY);
    }
    CHECK_INT(shiro_wg_handshake_finish(&handshake, response, sizeof(response), 5000, &session), SHIRO_OK);
    CHECK_INT(session.active, 1);
    CHECK_INT(session.remote_index, 0x12345678u);
    CHECK(memcmp(session.send_key, server_recv, 32) == 0);
    CHECK(memcmp(session.recv_key, server_send, 32) == 0);
    CHECK_INT(shiro_wg_session_age_ms(&session, 5200), 200);
    for (i = 0; i < sizeof(packet); ++i) packet[i] = (uint8_t)(0x40 + i);
    CHECK_INT(shiro_wg_seal(&session, packet, sizeof(packet), datagram, sizeof(datagram), &out_len), SHIRO_OK);
    CHECK_INT(out_len, 16 + 32 + 16);
    CHECK_INT(shiro_get_u32le(datagram), 4);
    CHECK_INT(shiro_get_u32le(datagram + 4), 0x12345678u);
    CHECK_INT(shiro_get_u64le(datagram + 8), 0);
    {
        uint8_t server_plain[32], server_key_nonce[12];
        data_nonce(server_key_nonce, 0);
        CHECK_INT(shiro_chacha20poly1305_open(server_recv, server_key_nonce, NULL, 0, datagram + 16, 32, server_plain, datagram + 48), SHIRO_OK);
        CHECK(memcmp(server_plain, packet, sizeof(packet)) == 0);
    }
    {
        uint8_t server_datagram[SHIRO_WG_MAX_DATAGRAM], server_plain[32], tag[16];
        size_t server_len;
        uint8_t headers[16];
        memset(headers, 0, sizeof(headers));
        shiro_put_u32le(headers, 4);
        shiro_put_u32le(headers + 4, session.local_index);
        shiro_put_u64le(headers + 8, 0);
        memset(server_plain, 0, sizeof(server_plain));
        for (i = 0; i < 24; ++i) server_plain[i] = (uint8_t)(0x80 + i);
        data_nonce(nonce, 0);
        CHECK_INT(shiro_chacha20poly1305_seal(server_send, nonce, NULL, 0, server_plain, sizeof(server_plain), server_datagram + 16, tag), SHIRO_OK);
        memcpy(server_datagram, headers, 16);
        memcpy(server_datagram + 16 + 32, tag, 16);
        server_len = 16 + 32 + 16;
        CHECK_INT(shiro_wg_open(&session, server_datagram, server_len, opened, sizeof(opened), &out_len), SHIRO_OK);
        CHECK_INT(out_len, 32);
        CHECK(memcmp(opened, server_plain, 24) == 0);
        CHECK_INT(shiro_wg_open(&session, server_datagram, server_len, opened, sizeof(opened), &out_len), SHIRO_E_RETRY);
    }
    check_amnezia_framing();
    puts("wireguard ok");
    return 0;
}
