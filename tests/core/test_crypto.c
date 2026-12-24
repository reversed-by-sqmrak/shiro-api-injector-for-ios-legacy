#include <arpa/inet.h>
#include <string.h>

#include "test_util.h"
#include "shiro_base64.h"
#include "shiro_blake2s.h"
#include "shiro_bytes.h"
#include "shiro_crypto.h"
#include "shiro_ip.h"
#include "shiro_nat64.h"

static void check_blake2s(void) {
    uint8_t out[32], key[32], keyed[16];
    size_t i;
    CHECK_INT(shiro_blake2s(out, 32, NULL, 0, "", 0), SHIRO_OK);
    {
        unsigned char expected[32];
        CHECK_INT(test_hex("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", expected, 32), 32);
        CHECK(memcmp(out, expected, 32) == 0);
    }
    CHECK_INT(shiro_blake2s(out, 32, NULL, 0, "abc", 3), SHIRO_OK);
    {
        unsigned char expected[32];
        CHECK_INT(test_hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", expected, 32), 32);
        CHECK(memcmp(out, expected, 32) == 0);
    }
    for (i = 0; i < sizeof(key); ++i) key[i] = (uint8_t)i;
    CHECK_INT(shiro_blake2s(keyed, 16, key, 32, "abc", 3), SHIRO_OK);
    {
        unsigned char expected[16];
        CHECK_INT(test_hex("61ba5f165c194692e09d12520cc4c74a", expected, 16), 16);
        CHECK(memcmp(keyed, expected, 16) == 0);
    }
    CHECK_INT(shiro_blake2s_hmac(out, key, 32, "abc", 3), SHIRO_OK);
    {
        unsigned char expected[32];
        CHECK_INT(test_hex("82623be5bc0a391b24dce53e67d028eff92d586de0485ac37822e597d049c74f", expected, 32), 32);
        CHECK(memcmp(out, expected, 32) == 0);
    }
}

static void check_x25519(void) {
    unsigned char priv[32], expected_pub[32], other_priv[32], other_pub[32], shared[32], expected_shared[32];
    size_t i;
    for (i = 0; i < 32; ++i) priv[i] = (uint8_t)i;
    for (i = 0; i < 32; ++i) other_priv[i] = (uint8_t)(32 + i);
    CHECK_INT(test_hex("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f", expected_pub, 32), 32);
    CHECK_INT(test_hex("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254", other_pub, 32), 32);
    CHECK_INT(test_hex("9663aa1da97e848a914a436d04163dfbb89178f107f1b5b77ed3854203382854", expected_shared, 32), 32);
    CHECK_INT(shiro_x25519_public(priv, shared), SHIRO_OK);
    CHECK(memcmp(shared, expected_pub, 32) == 0);
    CHECK_INT(shiro_x25519_public(other_priv, shared), SHIRO_OK);
    CHECK(memcmp(shared, other_pub, 32) == 0);
    CHECK_INT(shiro_x25519_shared(priv, other_pub, shared), SHIRO_OK);
    CHECK(memcmp(shared, expected_shared, 32) == 0);
    {
        unsigned char zero[32];
        memset(zero, 0, sizeof(zero));
        CHECK_INT(shiro_x25519_shared(priv, zero, shared), SHIRO_E_SECURITY);
    }
}

static void check_aead(void) {
    unsigned char key[32], nonce[12], aad[12], plain[114], cipher[114], tag[16], expected[114], expected_tag[16], opened[114];
    const char *text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    CHECK_INT(test_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32), 32);
    CHECK_INT(test_hex("070000004041424344454647", nonce, 12), 12);
    CHECK_INT(test_hex("50515253c0c1c2c3c4c5c6c7", aad, 12), 12);
    CHECK_INT(strlen(text), sizeof(plain));
    memcpy(plain, text, sizeof(plain));
    CHECK_INT(test_hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116", expected, 114), 114);
    CHECK_INT(test_hex("1ae10b594f09e26a7e902ecbd0600691", expected_tag, 16), 16);
    CHECK_INT(shiro_chacha20poly1305_seal(key, nonce, aad, sizeof(aad), plain, sizeof(plain), cipher, tag), SHIRO_OK);
    CHECK(memcmp(cipher, expected, sizeof(cipher)) == 0);
    CHECK(memcmp(tag, expected_tag, sizeof(tag)) == 0);
    CHECK_INT(shiro_chacha20poly1305_open(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher), opened, tag), SHIRO_OK);
    CHECK(memcmp(opened, plain, sizeof(plain)) == 0);
    tag[0] ^= 1;
    CHECK_INT(shiro_chacha20poly1305_open(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher), opened, tag), SHIRO_E_SECURITY);
}

static void check_base64(void) {
    char text[64];
    unsigned char data[32], decoded[32];
    size_t length = 0, got = 0, i;
    for (i = 0; i < sizeof(data); ++i) data[i] = (uint8_t)(i + 1);
    CHECK_INT(shiro_base64_encode(data, sizeof(data), text, sizeof(text), &length), SHIRO_OK);
    CHECK_STR(text, "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=");
    CHECK_INT(shiro_base64_decode(text, length, decoded, sizeof(decoded), &got), SHIRO_OK);
    CHECK_INT(got, 32);
    CHECK(memcmp(decoded, data, 32) == 0);
    CHECK_INT(shiro_base64_decode("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", length - 1, decoded, sizeof(decoded), &got), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_base64_decode("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyB=", length, decoded, sizeof(decoded), &got), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_base64_decode("AQID BAUG", 9, decoded, sizeof(decoded), &got), SHIRO_E_MALFORMED);
}

static void check_ip_and_nat64(void) {
    uint8_t address[16];
    uint8_t length = 0, prefix[12], v4[4], v6[16], expected[16];
    char text[64];
    CHECK_INT(shiro_ip_parse("192.0.2.7", 9, address, &length), SHIRO_OK);
    CHECK_INT(length, 4);
    CHECK_INT(shiro_ip_parse("2001:db8::1", 11, address, &length), SHIRO_OK);
    CHECK_INT(length, 16);
    CHECK_INT(shiro_ip_parse("2001:db8::1/64", 13, address, &length), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_nat64_parse_prefix("2a00:1098:2b::/96", 17, prefix), SHIRO_OK);
    CHECK_INT(shiro_nat64_format_prefix(prefix, text, sizeof(text)), 0);
    CHECK_STR(text, "2a00:1098:2b::/96");
    CHECK_INT(shiro_nat64_parse_prefix("2a00:1098:2b::/64", 17, prefix), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_nat64_parse_prefix("2a00:1098:2b::1/96", 18, prefix), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_nat64_parse_prefix("::/96", 5, prefix), SHIRO_E_MALFORMED);
    {
        const shiro_nat64_route *routes;
        size_t count = 0, index;
        routes = shiro_nat64_routes(&count);
        CHECK(count > 0);
        for (index = 0; index < count; ++index) {
            uint8_t parsed[12];
            char formatted[64];
            CHECK_INT(shiro_nat64_parse_prefix(routes[index].prefix, strlen(routes[index].prefix), parsed), SHIRO_OK);
            CHECK_INT(shiro_nat64_format_prefix(parsed, formatted, sizeof(formatted)), 0);
            CHECK_STR(formatted, routes[index].prefix);
        }
    }
    CHECK_INT(test_hex("01020304", v4, 4), 4);
    CHECK_INT(shiro_nat64_parse_prefix("2a00:1098:2b::/96", 17, prefix), SHIRO_OK);
    shiro_nat64_synthesize(prefix, v4, v6);
    CHECK_INT(test_hex("2a001098002b00000000000001020304", expected, 16), 16);
    CHECK(memcmp(v6, expected, 16) == 0);
    {
        unsigned char packet[40];
        size_t trim = 0;
        memset(packet, 0, sizeof(packet));
        packet[0] = 0x45;
        packet[2] = 0; packet[3] = 28;
        CHECK_INT(shiro_ip_trim(packet, 40, &trim), SHIRO_OK);
        CHECK_INT(trim, 28);
        packet[3] = 60;
        CHECK_INT(shiro_ip_trim(packet, 40, &trim), SHIRO_E_MALFORMED);
    }
}

int main(void) {
    check_blake2s();
    check_x25519();
    check_aead();
    check_base64();
    check_ip_and_nat64();
    puts("crypto ok");
    return 0;
}
