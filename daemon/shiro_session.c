#include "shiro_session.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "shiro_bytes.h"
#include "shiro_ip.h"
#include "shiro_logger.h"
#include "shiro_masque.h"
#include "shiro_net.h"
#include "shiro_paths.h"
#include "shiro_time.h"
#include "shiro_tunnel.h"
#include "shiro_wg_link.h"
#include "utun_device.h"

#define SESSION_MAX_ATTEMPTS 5
#define SESSION_POLL_MS 500
#define SESSION_BACKOFF_MAX_MS 30000

struct shiro_session {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int wake[2];
    int quit;
    int wanted;
    int have_profile;
    shiro_profile profile;
    unsigned generation;
    shiro_session_state state;
    uint32_t profile_id;
    char profile_name[SHIRO_PROFILE_NAME_MAX];
    char last_error[512];
    int auto_reconnect;
    uint64_t bytes_in, bytes_out;
    uint64_t packets_in, packets_out;
    uint64_t dropped;
    uint64_t handshakes;
    int64_t up_since_ms;
};

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static void wake_session(shiro_session *session) {
    char byte = 1;
    if (session && session->wake[1] >= 0) (void)write(session->wake[1], &byte, 1);
}

static void drain_wake(shiro_session *session) {
    char buffer[64];
    for (;;) {
        ssize_t n = read(session->wake[0], buffer, sizeof(buffer));
        if (n > 0) continue;
        if (n < 0 && errno == EINTR) continue;
        break;
    }
}

static int session_cancelled(shiro_session *session, unsigned generation) {
    int cancelled;
    pthread_mutex_lock(&session->lock);
    cancelled = session->quit || !session->wanted || session->generation != generation;
    pthread_mutex_unlock(&session->lock);
    return cancelled;
}

static void mark_up(shiro_session *session, unsigned generation, int64_t now_ms) {
    pthread_mutex_lock(&session->lock);
    if (session->wanted && session->generation == generation && !session->quit) {
        session->state = SHIRO_SESSION_UP;
        session->up_since_ms = now_ms;
        session->last_error[0] = '\0';
    }
    pthread_mutex_unlock(&session->lock);
}

static void publish_stats(shiro_session *session, uint64_t bytes_in, uint64_t bytes_out,
                          uint64_t packets_in, uint64_t packets_out, uint64_t dropped, uint64_t handshakes) {
    pthread_mutex_lock(&session->lock);
    session->bytes_in = bytes_in;
    session->bytes_out = bytes_out;
    session->packets_in = packets_in;
    session->packets_out = packets_out;
    session->dropped = dropped;
    session->handshakes = handshakes;
    pthread_mutex_unlock(&session->lock);
}

static int wait_for_change(shiro_session *session, int milliseconds, unsigned generation) {
    int64_t deadline = shiro_now_ms() + milliseconds;
    for (;;) {
        int64_t now = shiro_now_ms();
        struct pollfd descriptor;
        int rc;
        int changed;
        if (now >= deadline) return session_cancelled(session, generation);
        descriptor.fd = session->wake[0];
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        rc = poll(&descriptor, 1, (int)(deadline - now));
        if (rc < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if (rc > 0) {
            drain_wake(session);
            pthread_mutex_lock(&session->lock);
            changed = session->quit || !session->wanted || session->generation != generation;
            pthread_mutex_unlock(&session->lock);
            if (changed) return 1;
        }
    }
}

static void sleep_before_retry(shiro_session *session, unsigned generation, unsigned attempt) {
    int wait_ms = 2000;
    unsigned i;
    for (i = 0; i + 1 < attempt && wait_ms < SESSION_BACKOFF_MAX_MS; ++i) wait_ms *= 2;
    if (wait_ms > SESSION_BACKOFF_MAX_MS) wait_ms = SESSION_BACKOFF_MAX_MS;
    (void)wait_for_change(session, wait_ms, generation);
}

static int frame_family(uint8_t family) {
    if (family == AF_INET) return 4;
    if (family == AF_INET6) return 30;
    return 0;
}

static int write_packet_to_utun(utun_device_t *device, const uint8_t *packet, size_t len) {
    uint8_t frame[SHIRO_WG_LINK_PACKET_MAX + 4];
    uint8_t family;
    if (!packet || !len || len > SHIRO_WG_LINK_PACKET_MAX) return -1;
    if ((packet[0] >> 4) == 4) family = AF_INET;
    else if ((packet[0] >> 4) == 6) family = AF_INET6;
    else return -1;
    memset(frame, 0, 4);
    frame[3] = family;
    memcpy(frame + 4, packet, len);
    {
        utun_device_status_t status = utun_device_write_frame(device, frame, len + 4);
        if (status == UTUN_DEVICE_OK) return 0;
        if (status == UTUN_DEVICE_AGAIN) return 0;
        return -1;
    }
}

static shiro_status run_tunnel(shiro_session *session, const shiro_profile *profile, unsigned generation,
                               unsigned attempt, int *reached_up, char *error, size_t error_cap) {
    shiro_tunnel tunnel;
    shiro_wg_link *wg = NULL;
    shiro_masque *masque = NULL;
    uint8_t endpoint[16];
    uint8_t endpoint_len = 0;
    uint16_t port;
    int up = 0;
    int64_t last_stats = 0, next_network_check;
    shiro_status result = SHIRO_E_IO;
    if (error && error_cap) error[0] = '\0';
    shiro_tunnel_init(&tunnel);
    result = shiro_net_resolve_endpoint(profile, endpoint, &endpoint_len, error, error_cap);
    if (result != SHIRO_OK) return result;
    if (profile->endpoint_port_count == 0) { set_error(error, error_cap, "the profile has no endpoint port"); return SHIRO_E_ARG; }
    port = profile->endpoint_ports[attempt % profile->endpoint_port_count];
    result = shiro_tunnel_open(&tunnel, endpoint, endpoint_len, profile, SHIRO_ROUTE_JOURNAL, error, error_cap);
    if (result != SHIRO_OK) return result;
    if (profile->kind == SHIRO_PROFILE_WIREGUARD) {
        result = shiro_wg_link_open(&wg, profile, endpoint, endpoint_len, port, shiro_now_ms(), error, error_cap);
        if (result != SHIRO_OK) { shiro_tunnel_close(&tunnel); return result; }
    } else {
        result = shiro_masque_connect(&masque, profile, endpoint, endpoint_len, port, shiro_now_ms(), error, error_cap);
        if (result != SHIRO_OK) { shiro_tunnel_close(&tunnel); return result; }
    }
    next_network_check = shiro_now_ms() + 5000;
    for (;;) {
        struct pollfd descriptors[3];
        int count = 1;
        int rc;
        int transport_index = -1;
        int64_t now;
        int sent_any = 0;
        if (session_cancelled(session, generation)) { result = SHIRO_OK; break; }
        now = shiro_now_ms();
        descriptors[0].fd = session->wake[0];
        descriptors[0].events = POLLIN;
        descriptors[0].revents = 0;
        descriptors[1].fd = tunnel.device.fd;
        descriptors[1].events = POLLIN;
        descriptors[1].revents = 0;
        descriptors[2].fd = -1;
        descriptors[2].events = 0;
        descriptors[2].revents = 0;
        if (wg) {
            descriptors[2].fd = shiro_wg_link_fd(wg);
            descriptors[2].events = shiro_wg_link_events(wg);
        } else if (masque) {
            descriptors[2].fd = shiro_masque_fd(masque);
            descriptors[2].events = shiro_masque_events(masque);
        }
        if (descriptors[2].fd >= 0) { transport_index = 2; count = 3; }
        rc = poll(descriptors, (nfds_t)count, SESSION_POLL_MS);
        if (rc < 0) {
            if (errno == EINTR) continue;
            set_error(error, error_cap, "poll failed in the tunnel loop");
            result = SHIRO_E_IO;
            break;
        }
        if (descriptors[0].revents & POLLIN) {
            drain_wake(session);
            if (session_cancelled(session, generation)) { result = SHIRO_OK; break; }
        }
        if (descriptors[1].revents & (POLLERR | POLLNVAL)) {
            set_error(error, error_cap, "the utun interface failed");
            result = SHIRO_E_IO;
            break;
        }
        if (descriptors[1].revents & POLLIN) {
            uint8_t frame[SHIRO_WG_LINK_PACKET_MAX + 16];
            unsigned burst;
            for (burst = 0; burst < 64u; ++burst) {
                size_t frame_len = 0;
                utun_device_status_t status = utun_device_read_frame(&tunnel.device, frame, sizeof(frame), &frame_len);
                size_t packet_len = 0;
                if (status == UTUN_DEVICE_AGAIN) break;
                if (status == UTUN_DEVICE_EOF) { set_error(error, error_cap, "the utun interface closed"); result = SHIRO_E_EOF; goto finished; }
                if (status != UTUN_DEVICE_OK) { set_error(error, error_cap, "the utun interface read failed"); result = SHIRO_E_IO; goto finished; }
                if (frame_len < 4 || frame[0] || frame[1] || frame[2] || !frame_family(frame[3])) continue;
                if (shiro_ip_trim(frame + 4, frame_len - 4, &packet_len) != SHIRO_OK) continue;
                if (!up) continue;
                if (wg) {
                    shiro_status sent = shiro_wg_link_send_packet(wg, frame + 4, packet_len);
                    if (sent == SHIRO_OK) sent_any = 1;
                } else if (masque) {
                    shiro_status sent = shiro_masque_send_packet(masque, frame + 4, packet_len);
                    if (sent == SHIRO_OK) sent_any = 1;
                }
            }
        }
        if (transport_index == 2) {
            if (wg) {
                shiro_status step = shiro_wg_link_step(wg, descriptors[2].revents, now, error, error_cap);
                if (step != SHIRO_OK) { result = step; goto finished; }
            } else if (masque) {
                shiro_status step = shiro_masque_step(masque, descriptors[2].revents, now, error, error_cap);
                if (step != SHIRO_OK) { result = step; goto finished; }
            }
        }
        if (!up) {
            int ready = wg ? shiro_wg_link_ready(wg) : masque ? shiro_masque_ready(masque) : 0;
            if (ready) {
                result = shiro_tunnel_activate(&tunnel, profile, error, error_cap);
                if (result != SHIRO_OK) goto finished;
                up = 1;
                *reached_up = 1;
                mark_up(session, generation, now);
                shiro_log_line("profile %u: tunnel is up", profile->id);
            }
        }
        if (masque && sent_any) {
            shiro_status step = shiro_masque_step(masque, 0, now, error, error_cap);
            if (step != SHIRO_OK) { result = step; goto finished; }
        }
        {
            unsigned burst;
            for (burst = 0; burst < 64u; ++burst) {
                uint8_t packet[SHIRO_WG_LINK_PACKET_MAX];
                size_t packet_len = 0;
                shiro_status pop = wg ? shiro_wg_link_pop_packet(wg, packet, sizeof(packet), &packet_len)
                                      : masque ? shiro_masque_pop_packet(masque, packet, sizeof(packet), &packet_len)
                                               : SHIRO_E_NOTFOUND;
                if (pop == SHIRO_E_NOTFOUND) break;
                if (pop != SHIRO_OK) continue;
                if (write_packet_to_utun(&tunnel.device, packet, packet_len) != 0) {
                    set_error(error, error_cap, "the utun interface write failed");
                    result = SHIRO_E_IO;
                    goto finished;
                }
            }
        }
        if (!wg && !masque) { result = SHIRO_E_STATE; goto finished; }
        if (now >= last_stats + 1000) {
            if (wg) {
                shiro_wg_link_stats stats;
                shiro_wg_link_get_stats(wg, &stats);
                publish_stats(session, stats.bytes_in, stats.bytes_out, stats.packets_in, stats.packets_out,
                              stats.rx_dropped + stats.tx_dropped, stats.handshakes);
            } else {
                shiro_masque_stats stats;
                shiro_masque_get_stats(masque, &stats);
                publish_stats(session, stats.bytes_in, stats.bytes_out, stats.packets_in, stats.packets_out,
                              stats.rx_dropped + stats.tx_dropped, 0);
            }
            last_stats = now;
        }
        if (now >= next_network_check) {
            char live[16];
            if (utun_device_live_physical(live, sizeof(live)) == 0 &&
                strcmp(live, shiro_tunnel_physical(&tunnel)) != 0) {
                set_error(error, error_cap, "the physical network changed");
                result = SHIRO_E_IO;
                goto finished;
            }
            next_network_check = now + 5000;
        }
    }
finished:
    if (wg) {
        shiro_wg_link_stats stats;
        shiro_wg_link_get_stats(wg, &stats);
        publish_stats(session, stats.bytes_in, stats.bytes_out, stats.packets_in, stats.packets_out,
                      stats.rx_dropped + stats.tx_dropped, stats.handshakes);
    } else if (masque) {
        shiro_masque_stats stats;
        shiro_masque_get_stats(masque, &stats);
        publish_stats(session, stats.bytes_in, stats.bytes_out, stats.packets_in, stats.packets_out,
                      stats.rx_dropped + stats.tx_dropped, 0);
    }
    if (masque) shiro_masque_close(masque);
    if (wg) shiro_wg_link_close(wg);
    shiro_tunnel_close(&tunnel);
    return result;
}

static void *session_thread(void *context) {
    shiro_session *session = context;
    for (;;) {
        shiro_profile profile;
        unsigned generation;
        int wanted;
        int quit;
        unsigned attempts = 0;
        pthread_mutex_lock(&session->lock);
        while (!session->wanted && !session->quit) pthread_cond_wait(&session->cond, &session->lock);
        quit = session->quit;
        wanted = session->wanted;
        if (quit) { pthread_mutex_unlock(&session->lock); break; }
        if (!wanted) { pthread_mutex_unlock(&session->lock); continue; }
        profile = session->profile;
        generation = session->generation;
        pthread_mutex_unlock(&session->lock);
        shiro_log_line("profile %u (%s): connecting", profile.id, profile.name);
        for (;;) {
            int reached_up = 0;
            char error[512] = "";
            shiro_status result;
            unsigned next_attempt;
            pthread_mutex_lock(&session->lock);
            if (session->quit || !session->wanted || session->generation != generation) {
                pthread_mutex_unlock(&session->lock);
                break;
            }
            session->state = SHIRO_SESSION_CONNECTING;
            pthread_mutex_unlock(&session->lock);
            result = run_tunnel(session, &profile, generation, attempts, &reached_up, error, sizeof(error));
            if (error[0] == '\0' && result != SHIRO_OK) set_error(error, sizeof(error), "the tunnel ended");
            pthread_mutex_lock(&session->lock);
            if (session->quit || session->generation != generation) {
                pthread_mutex_unlock(&session->lock);
                break;
            }
            if (!session->wanted) {
                session->state = SHIRO_SESSION_OFF;
                session->up_since_ms = 0;
                session->last_error[0] = '\0';
                pthread_mutex_unlock(&session->lock);
                break;
            }
            if (result == SHIRO_OK) {
                /* cancellation changes generation, which was handled above */
                pthread_mutex_unlock(&session->lock);
                break;
            }
            if (reached_up) attempts = 0;
            ++attempts;
            snprintf(session->last_error, sizeof(session->last_error), "%s", error);
            {
                int terminal = result == SHIRO_E_SECURITY || result == SHIRO_E_MALFORMED ||
                               result == SHIRO_E_UNSUPPORTED || result == SHIRO_E_ARG;
                if (terminal || !session->auto_reconnect || attempts >= SESSION_MAX_ATTEMPTS) {
                    session->state = SHIRO_SESSION_FAILED;
                    session->wanted = 0;
                    session->up_since_ms = 0;
                    pthread_mutex_unlock(&session->lock);
                    shiro_log_line("profile %u: %s", profile.id, error);
                    break;
                }
            }
            session->state = SHIRO_SESSION_CONNECTING;
            next_attempt = attempts;
            pthread_mutex_unlock(&session->lock);
            shiro_log_line("profile %u: %s; retry %u", profile.id, error, next_attempt);
            sleep_before_retry(session, generation, attempts);
            if (session_cancelled(session, generation)) break;
        }
        {
            pthread_mutex_lock(&session->lock);
            if (!session->wanted && session->state != SHIRO_SESSION_FAILED && session->state != SHIRO_SESSION_OFF)
                session->state = SHIRO_SESSION_OFF;
            if (!session->wanted && session->state == SHIRO_SESSION_OFF) {
                session->up_since_ms = 0;
                session->last_error[0] = '\0';
            }
            pthread_mutex_unlock(&session->lock);
        }
        shiro_wipe(&profile, sizeof(profile));
    }
    return NULL;
}

shiro_session *shiro_session_create(int auto_reconnect) {
    shiro_session *session = calloc(1, sizeof(*session));
    if (!session) return NULL;
    session->wake[0] = session->wake[1] = -1;
    if (pipe(session->wake) != 0) { free(session); return NULL; }
    {
        int i;
        for (i = 0; i < 2; ++i) {
            int flags = fcntl(session->wake[i], F_GETFL, 0);
            if (flags >= 0) (void)fcntl(session->wake[i], F_SETFL, flags | O_NONBLOCK);
        }
    }
    pthread_mutex_init(&session->lock, NULL);
    pthread_cond_init(&session->cond, NULL);
    session->auto_reconnect = auto_reconnect;
    if (pthread_create(&session->thread, NULL, session_thread, session) != 0) {
        close(session->wake[0]);
        close(session->wake[1]);
        pthread_mutex_destroy(&session->lock);
        pthread_cond_destroy(&session->cond);
        free(session);
        return NULL;
    }
    return session;
}

void shiro_session_destroy(shiro_session *session) {
    if (!session) return;
    pthread_mutex_lock(&session->lock);
    session->quit = 1;
    session->wanted = 0;
    session->generation++;
    pthread_cond_broadcast(&session->cond);
    pthread_mutex_unlock(&session->lock);
    wake_session(session);
    pthread_join(session->thread, NULL);
    close(session->wake[0]);
    close(session->wake[1]);
    pthread_mutex_destroy(&session->lock);
    pthread_cond_destroy(&session->cond);
    shiro_wipe(session, sizeof(*session));
    free(session);
}

int shiro_session_connect(shiro_session *session, const shiro_profile *profile, int auto_reconnect) {
    if (!session || !profile) return -1;
    pthread_mutex_lock(&session->lock);
    session->profile = *profile;
    session->have_profile = 1;
    session->profile_id = profile->id;
    snprintf(session->profile_name, sizeof(session->profile_name), "%s", profile->name);
    session->wanted = 1;
    session->auto_reconnect = auto_reconnect;
    session->generation++;
    session->state = SHIRO_SESSION_CONNECTING;
    session->last_error[0] = '\0';
    session->up_since_ms = 0;
    session->bytes_in = session->bytes_out = 0;
    session->packets_in = session->packets_out = 0;
    session->dropped = 0;
    session->handshakes = 0;
    pthread_cond_broadcast(&session->cond);
    pthread_mutex_unlock(&session->lock);
    wake_session(session);
    return 0;
}

void shiro_session_disconnect(shiro_session *session) {
    if (!session) return;
    pthread_mutex_lock(&session->lock);
    session->wanted = 0;
    session->generation++;
    session->state = SHIRO_SESSION_OFF;
    session->last_error[0] = '\0';
    session->up_since_ms = 0;
    session->bytes_in = session->bytes_out = 0;
    session->packets_in = session->packets_out = 0;
    session->dropped = 0;
    session->handshakes = 0;
    pthread_cond_broadcast(&session->cond);
    pthread_mutex_unlock(&session->lock);
    wake_session(session);
}

void shiro_session_set_auto_reconnect(shiro_session *session, int auto_reconnect) {
    if (!session) return;
    pthread_mutex_lock(&session->lock);
    session->auto_reconnect = auto_reconnect ? 1 : 0;
    pthread_mutex_unlock(&session->lock);
}

void shiro_session_get_status(shiro_session *session, shiro_session_status *status) {
    if (!status) return;
    memset(status, 0, sizeof(*status));
    if (!session) return;
    pthread_mutex_lock(&session->lock);
    status->state = session->state;
    status->enabled = session->wanted;
    status->auto_reconnect = session->auto_reconnect;
    status->profile_id = session->profile_id;
    snprintf(status->profile_name, sizeof(status->profile_name), "%s", session->profile_name);
    snprintf(status->last_error, sizeof(status->last_error), "%s", session->last_error);
    status->bytes_in = session->bytes_in;
    status->bytes_out = session->bytes_out;
    status->packets_in = session->packets_in;
    status->packets_out = session->packets_out;
    status->dropped = session->dropped;
    status->handshakes = session->handshakes;
    if (session->state == SHIRO_SESSION_UP && session->up_since_ms > 0) {
        int64_t now = shiro_now_ms();
        if (now > session->up_since_ms) status->uptime_ms = (uint64_t)(now - session->up_since_ms);
    }
    pthread_mutex_unlock(&session->lock);
}
