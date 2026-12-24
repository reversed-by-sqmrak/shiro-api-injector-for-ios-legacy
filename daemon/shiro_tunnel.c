#include "shiro_tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shiro_bytes.h"
#include "shiro_interface.h"
#include "shiro_ip.h"
#include "shiro_logger.h"
#include "utun_route.h"

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

void shiro_tunnel_init(shiro_tunnel *tunnel) {
    if (!tunnel) return;
    memset(tunnel, 0, sizeof(*tunnel));
    utun_device_init(&tunnel->device);
    shiro_dns_init(&tunnel->dns);
}

static int save_journal(const shiro_tunnel *tunnel) {
    char text[16384];
    char temporary[600];
    int n, path_length, fd;
    size_t done = 0;
    size_t text_length;
    if (!tunnel || !tunnel->journal[0]) return 0;
    n = tun_plan_save_leftovers(&tunnel->plan, text, sizeof(text));
    if (n < 0) return -1;
    text_length = (size_t)n;
    path_length = snprintf(temporary, sizeof(temporary), "%s.tmp", tunnel->journal);
    if (path_length < 0 || (size_t)path_length >= sizeof(temporary)) return -1;
    fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    while (done < text_length) {
        ssize_t written = write(fd, text + done, text_length - done);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) { close(fd); unlink(temporary); return -1; }
        done += (size_t)written;
    }
    if (fsync(fd) != 0 || fchmod(fd, 0600) != 0 || close(fd) != 0) { unlink(temporary); return -1; }
    if (rename(temporary, tunnel->journal) != 0) { unlink(temporary); return -1; }
    return 0;
}

shiro_status shiro_tunnel_recover(const char *journal) {
    char text[16385];
    int fd, used = 0;
    tun_plan_t plan;
    utun_route_result_t result;
    if (!journal || !journal[0]) return SHIRO_E_ARG;
    fd = open(journal, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? SHIRO_OK : SHIRO_E_STORAGE;
    {
        struct stat info;
        if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0 || info.st_size > (off_t)sizeof(text) - 1) {
            close(fd);
            return SHIRO_E_MALFORMED;
        }
    }
    for (;;) {
        ssize_t n = read(fd, text + used, sizeof(text) - 1 - (size_t)used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); return SHIRO_E_IO; }
        if (n == 0) break;
        used += (int)n;
        if (used == (int)sizeof(text) - 1) { close(fd); return SHIRO_E_LIMIT; }
    }
    close(fd);
    text[used] = '\0';
    if (tun_plan_load_leftovers(text, (size_t)used, &plan) != TUN_PLAN_OK) return SHIRO_E_MALFORMED;
    if (utun_route_revert(&plan, utun_route_system_executor(), &result) != UTUN_ROUTE_OK) return SHIRO_E_IO;
    if (unlink(journal) != 0 && errno != ENOENT) return SHIRO_E_STORAGE;
    return SHIRO_OK;
}

shiro_status shiro_tunnel_open(shiro_tunnel *tunnel, const uint8_t *endpoint, uint8_t endpoint_len,
                               const shiro_profile *profile, const char *journal, char *error, size_t error_cap) {
    tun_plan_input_t input;
    utun_route_path_t path;
    utun_route_error_t route_error;
    shiro_status status;
    if (!tunnel || !endpoint || !profile || !journal || !journal[0] || (endpoint_len != 4 && endpoint_len != 16))
        return SHIRO_E_ARG;
    if (error && error_cap) error[0] = '\0';
    if (tunnel->device.fd >= 0 || tunnel->applied) { set_error(error, error_cap, "the previous tunnel is still open"); return SHIRO_E_STATE; }
    status = shiro_tunnel_recover(journal);
    if (status != SHIRO_OK) { set_error(error, error_cap, "the previous routes could not be removed"); return status; }
    if (utun_route_system_path(endpoint, endpoint_len, &path, &route_error) != 0) {
        set_error(error, error_cap, route_error.message);
        return SHIRO_E_IO;
    }
    if (strncmp(path.ifname, "utun", 4) == 0 || strncmp(path.ifname, "ipsec", 5) == 0) {
        set_error(error, error_cap, "another vpn owns the physical route, disconnect it first");
        return SHIRO_E_STATE;
    }
    if (utun_device_open(&tunnel->device, 0) != UTUN_DEVICE_OK) {
        set_error(error, error_cap, "cannot open utun");
        return SHIRO_E_IO;
    }
    memset(&input, 0, sizeof(input));
    snprintf(input.ifname, sizeof(input.ifname), "%s", tunnel->device.ifname);
    snprintf(input.physical_ifname, sizeof(input.physical_ifname), "%s", path.ifname);
    input.route_ipv4 = profile->address4_count > 0;
    input.enable_ipv6 = profile->address6_count > 0 || endpoint_len == 16;
    if (endpoint_len == 4) {
        input.have_gateway4 = path.via_gateway;
        memcpy(input.gateway4, path.gateway, 4);
    } else {
        input.have_gateway6 = path.via_gateway;
        memcpy(input.gateway6, path.gateway, 16);
    }
    input.endpoint_count = 1;
    input.endpoints[0].address_len = endpoint_len;
    memcpy(input.endpoints[0].address, endpoint, endpoint_len);
    if (tun_plan_build(&input, &tunnel->plan) != TUN_PLAN_OK) {
        set_error(error, error_cap, "cannot build the route plan");
        utun_device_close(&tunnel->device);
        return SHIRO_E_MALFORMED;
    }
    snprintf(tunnel->journal, sizeof(tunnel->journal), "%s", journal);
    return SHIRO_OK;
}

shiro_status shiro_tunnel_activate(shiro_tunnel *tunnel, const shiro_profile *profile, char *error, size_t error_cap) {
    shiro_interface interface;
    utun_route_result_t result;
    shiro_status status;
    const char *dns[SHIRO_PROFILE_DNS_MAX];
    size_t i;
    if (!tunnel || !profile || tunnel->device.fd < 0 || tunnel->applied) return SHIRO_E_ARG;
    if (error && error_cap) error[0] = '\0';
    memset(&interface, 0, sizeof(interface));
    snprintf(interface.ifname, sizeof(interface.ifname), "%s", tunnel->device.ifname);
    interface.mtu = profile->mtu;
    if (profile->address4_count) {
        if (shiro_ip_format(profile->address4[0], 4, interface.ipv4, sizeof(interface.ipv4)) != 0) {
            set_error(error, error_cap, "cannot format the tunnel ipv4 address");
            return SHIRO_E_MALFORMED;
        }
        snprintf(interface.peer4, sizeof(interface.peer4), "%s", interface.ipv4);
        interface.has_ipv4 = 1;
    }
    if (profile->address6_count) {
        if (shiro_ip_format(profile->address6[0], 16, interface.ipv6, sizeof(interface.ipv6)) != 0) {
            set_error(error, error_cap, "cannot format the tunnel ipv6 address");
            return SHIRO_E_MALFORMED;
        }
        interface.has_ipv6 = 1;
    }
    if (shiro_interface_up(&interface) != 0) {
        set_error(error, error_cap, "cannot configure the utun interface");
        return SHIRO_E_IO;
    }
    if (utun_route_apply_verified(&tunnel->plan, utun_route_system_executor(), &result) != UTUN_ROUTE_OK) {
        set_error(error, error_cap, result.failed_message[0] ? result.failed_message : "cannot install the tunnel routes");
        if (result.rollback_failures && save_journal(tunnel) != 0) set_error(error, error_cap, "cannot save the route recovery journal");
        return SHIRO_E_IO;
    }
    tunnel->applied = 1;
    if (save_journal(tunnel) != 0) {
        set_error(error, error_cap, "cannot save the route recovery journal");
        return SHIRO_E_STORAGE;
    }
    if (profile->dns_count == 0) return SHIRO_OK;
    for (i = 0; i < profile->dns_count; ++i) dns[i] = profile->dns[i];
    status = shiro_dns_publish(&tunnel->dns, tunnel->device.ifname,
                               interface.has_ipv4 ? interface.ipv4 : NULL,
                               interface.has_ipv4 ? interface.peer4 : NULL,
                               dns, profile->dns_count, error, error_cap);
    return status;
}

void shiro_tunnel_close(shiro_tunnel *tunnel) {
    utun_route_result_t result;
    if (!tunnel) return;
    shiro_dns_withdraw(&tunnel->dns);
    if (tunnel->applied) {
        if (utun_route_revert(&tunnel->plan, utun_route_system_executor(), &result) == UTUN_ROUTE_OK) {
            if (tunnel->journal[0] && unlink(tunnel->journal) != 0 && errno != ENOENT)
                shiro_log_line("route journal could not be removed: %s", strerror(errno));
        } else {
            shiro_log_line("route cleanup failed: %s", result.rollback_message[0] ? result.rollback_message : "the kernel refused a route delete");
        }
        tunnel->applied = 0;
    }
    utun_device_close(&tunnel->device);
    tunnel->journal[0] = '\0';
}

const char *shiro_tunnel_physical(const shiro_tunnel *tunnel) {
    return tunnel ? tunnel->plan.physical_ifname : "";
}
