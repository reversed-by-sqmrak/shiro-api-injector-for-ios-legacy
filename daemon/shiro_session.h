#ifndef SHIRO_SESSION_H
#define SHIRO_SESSION_H

#include <stdint.h>

#include "shiro_profile.h"

/* the one thread that owns a tunnel and its retry loop. the control side
   copies the chosen profile, asks for a connection or a disconnect, and reads
   the status without ever touching the tunnel itself */

typedef enum shiro_session_state {
    SHIRO_SESSION_OFF = 0,
    SHIRO_SESSION_CONNECTING = 1,
    SHIRO_SESSION_UP = 2,
    SHIRO_SESSION_FAILED = 3
} shiro_session_state;

typedef struct shiro_session_status {
    shiro_session_state state;
    int enabled;
    int auto_reconnect;
    uint32_t profile_id;
    char profile_name[SHIRO_PROFILE_NAME_MAX];
    char last_error[512];
    uint64_t bytes_in, bytes_out;
    uint64_t packets_in, packets_out;
    uint64_t dropped;
    uint64_t handshakes;
    uint64_t uptime_ms;
} shiro_session_status;

typedef struct shiro_session shiro_session;

shiro_session *shiro_session_create(int auto_reconnect);
void shiro_session_destroy(shiro_session *session);
int shiro_session_connect(shiro_session *session, const shiro_profile *profile, int auto_reconnect);
void shiro_session_disconnect(shiro_session *session);
void shiro_session_set_auto_reconnect(shiro_session *session, int auto_reconnect);
void shiro_session_get_status(shiro_session *session, shiro_session_status *status);

#endif
