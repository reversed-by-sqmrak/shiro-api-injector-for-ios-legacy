#include "shiro_net.h"

#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "shiro_ip.h"
#include "shiro_nat64.h"

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

shiro_status shiro_net_resolve_endpoint(const shiro_profile *profile, uint8_t out[16], uint8_t *out_len,
                                        char *error, size_t error_cap) {
    uint8_t address[16];
    uint8_t address_len = 0;
    shiro_status status;
    if (error && error_cap) error[0] = '\0';
    if (out_len) *out_len = 0;
    if (!profile || !out || !out_len) return SHIRO_E_ARG;
    status = shiro_profile_endpoint_address(profile, profile->endpoint_port_count ? profile->endpoint_ports[0] : 0,
                                            address, &address_len, NULL);
    if (status == SHIRO_OK) {
        memcpy(out, address, address_len);
        *out_len = address_len;
        return SHIRO_OK;
    }
    if (status != SHIRO_E_NOTFOUND) {
        set_error(error, error_cap, status == SHIRO_E_UNSUPPORTED ? "the server endpoint cannot use this exit route" : "the server endpoint is not valid");
        return status;
    }
    {
        struct addrinfo hints;
        struct addrinfo *result = NULL, *item;
        int rc;
        uint8_t first4[4], first6[16];
        int have4 = 0, have6 = 0;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = profile->has_nat64 ? AF_INET : AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        rc = getaddrinfo(profile->endpoint_host, NULL, &hints, &result);
        if (rc != 0) {
            set_error(error, error_cap, "cannot resolve the server name");
            return SHIRO_E_IO;
        }
        for (item = result; item; item = item->ai_next) {
            if (item->ai_family == AF_INET && item->ai_addrlen >= sizeof(struct sockaddr_in)) {
                const struct sockaddr_in *in = (const struct sockaddr_in *)item->ai_addr;
                if (!have4) { memcpy(first4, &in->sin_addr, 4); have4 = 1; }
            } else if (item->ai_family == AF_INET6 && item->ai_addrlen >= sizeof(struct sockaddr_in6)) {
                const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)item->ai_addr;
                if (!have6) { memcpy(first6, &in6->sin6_addr, 16); have6 = 1; }
            }
        }
        freeaddrinfo(result);
        if (profile->has_nat64) {
            if (!have4) {
                set_error(error, error_cap, "the server name has no ipv4 address for the nat64 exit");
                return SHIRO_E_IO;
            }
            shiro_nat64_synthesize(profile->nat64_prefix, first4, out);
            *out_len = 16;
            return SHIRO_OK;
        }
        if (have4) {
            memcpy(out, first4, 4);
            *out_len = 4;
            return SHIRO_OK;
        }
        if (have6) {
            memcpy(out, first6, 16);
            *out_len = 16;
            return SHIRO_OK;
        }
        set_error(error, error_cap, "the server name returned no usable address");
        return SHIRO_E_IO;
    }
}
