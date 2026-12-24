#include <stdlib.h>
#include <string.h>

#include "test_util.h"
#include "shiro_profile.h"
#include "shiro_ip.h"
#include "shiro_nat64.h"

static const char *valid_conf =
"[Interface]\n"
"PrivateKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n"
"Address = 172.16.0.2/32, 2606:4700:110:8a36::2/128\n"
"DNS = 1.1.1.1, 2606:4700:4700::1111\n"
"MTU = 1280\n"
"Jc = 4\n"
"Jmin = 40\n"
"Jmax = 70\n"
"S1 = 0\n"
"S2 = 0\n"
"H1 = 123\n"
"H2 = 456\n"
"H3 = 789\n"
"H4 = 1011\n"
"I1 = <b 0x0102><r 8>\n"
"ListenPort = 51820\n"
"[Peer]\n"
"PublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=\n"
"PresharedKey = QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A=\n"
"Endpoint = engage.cloudflareclient.com:2408\n"
"AllowedIPs = 0.0.0.0/0, ::/0\n"
"PersistentKeepalive = 25\n";

static void check_conf(void) {
    shiro_profile profile;
    char json[16384];
    size_t json_len = 0;
    shiro_profile restored;
    CHECK_INT(shiro_profile_from_conf(valid_conf, strlen(valid_conf), "WARP imported", &profile), SHIRO_OK);
    CHECK_INT(profile.kind, SHIRO_PROFILE_WIREGUARD);
    CHECK_STR(profile.name, "WARP imported");
    CHECK_INT(profile.endpoint_port_count, 1);
    CHECK_INT(profile.endpoint_ports[0], 2408);
    CHECK_STR(profile.endpoint_host, "engage.cloudflareclient.com");
    CHECK_INT(profile.address4_count, 1);
    CHECK_INT(profile.address6_count, 1);
    CHECK_INT(profile.dns_count, 2);
    CHECK_INT(profile.has_preshared, 1);
    CHECK_INT(profile.mtu, 1280);
    CHECK_INT(profile.jc, 4);
    CHECK_INT(profile.jmin, 40);
    CHECK_INT(profile.jmax, 70);
    CHECK_INT(profile.h1, 123);
    CHECK_INT(profile.h4, 1011);
    CHECK_STR(profile.signatures[0], "<b 0x0102><r 8>");
    CHECK_INT(shiro_profile_to_json(&profile, json, sizeof(json), &json_len), SHIRO_OK);
    CHECK(json_len > 0);
    CHECK(strstr(json, "\"type\":\"amneziawg\"") != NULL);
    CHECK_INT(shiro_profile_from_json(json, json_len, &restored), SHIRO_OK);
    CHECK_STR(restored.name, profile.name);
    CHECK_STR(restored.endpoint_host, profile.endpoint_host);
    CHECK_INT(restored.endpoint_ports[0], profile.endpoint_ports[0]);
    CHECK_INT(restored.jc, profile.jc);
    CHECK_STR(restored.signatures[0], profile.signatures[0]);
    CHECK(memcmp(restored.private_key, profile.private_key, 32) == 0);
    CHECK(memcmp(restored.peer_public, profile.peer_public, 32) == 0);
    CHECK_INT(restored.address6_count, 1);
}

static void check_bad_conf(void) {
    shiro_profile profile;
    const char *two_peers =
        "[Interface]\nPrivateKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nAddress = 172.16.0.2/32\n"
        "[Peer]\nPublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=\nEndpoint = 1.2.3.4:2408\n"
        "[Peer]\nPublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=\nEndpoint = 1.2.3.5:2408\n";
    const char *unknown = "[Interface]\nPrivateKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nAddress = 172.16.0.2/32\nFirewall = yes\n";
    const char *missing = "[Interface]\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=\nEndpoint = 1.2.3.4:2408\n";
    CHECK_INT(shiro_profile_from_conf(two_peers, strlen(two_peers), NULL, &profile), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_profile_from_conf(unknown, strlen(unknown), NULL, &profile), SHIRO_E_UNSUPPORTED);
    CHECK_INT(shiro_profile_from_conf(missing, strlen(missing), NULL, &profile), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_profile_from_conf("not a config", 12, NULL, &profile), SHIRO_E_MALFORMED);
    CHECK_INT(shiro_profile_from_json("{", 1, &profile), SHIRO_E_MALFORMED);
}

static void check_nat64_fields(void) {
    shiro_profile profile;
    uint8_t address[16];
    uint8_t address_len = 0;
    CHECK_INT(shiro_profile_from_conf(valid_conf, strlen(valid_conf), "WARP", &profile), SHIRO_OK);
    CHECK_INT(shiro_profile_endpoint_address(&profile, 2408, address, &address_len, NULL), SHIRO_E_NOTFOUND);
    snprintf(profile.endpoint_host, sizeof(profile.endpoint_host), "162.159.192.1");
    CHECK_INT(shiro_nat64_parse_prefix("2602:fc59:b0:64::/96", strlen("2602:fc59:b0:64::/96"), profile.nat64_prefix), SHIRO_OK);
    profile.has_nat64 = 1;
    CHECK_INT(shiro_profile_endpoint_address(&profile, 2408, address, &address_len, NULL), SHIRO_OK);
    CHECK_INT(address_len, 16);
    {
        char text[64];
        CHECK_INT(shiro_ip_format(address, 16, text, sizeof(text)), 0);
        CHECK_STR(text, "2602:fc59:b0:64::a29f:c001");
    }
}

int main(void) {
    check_conf();
    check_bad_conf();
    check_nat64_fields();
    puts("profile ok");
    return 0;
}
