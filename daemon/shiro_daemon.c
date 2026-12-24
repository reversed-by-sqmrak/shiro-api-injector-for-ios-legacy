#include "shiro_daemon.h"

#include <stdio.h>
#include <string.h>

#include "shiro_bytes.h"

void shiro_daemon_init(shiro_daemon *daemon) {
    if (!daemon) return;
    memset(daemon, 0, sizeof(*daemon));
    pthread_mutex_init(&daemon->store_lock, NULL);
}

void shiro_daemon_destroy(shiro_daemon *daemon) {
    if (!daemon) return;
    shiro_store_clear(&daemon->store);
    pthread_mutex_destroy(&daemon->store_lock);
}

int shiro_daemon_connect_selected(shiro_daemon *daemon, char *error, size_t error_cap) {
    shiro_profile copy;
    int auto_reconnect;
    if (error && error_cap) error[0] = '\0';
    if (!daemon || !daemon->session) return -1;
    pthread_mutex_lock(&daemon->store_lock);
    {
        const shiro_profile *selected = shiro_store_selected(&daemon->store);
        if (!selected) {
            pthread_mutex_unlock(&daemon->store_lock);
            if (error && error_cap) snprintf(error, error_cap, "select a profile first");
            return -1;
        }
        copy = *selected;
        auto_reconnect = daemon->store.auto_reconnect;
    }
    pthread_mutex_unlock(&daemon->store_lock);
    if (shiro_session_connect(daemon->session, &copy, auto_reconnect) != 0) {
        if (error && error_cap) snprintf(error, error_cap, "cannot start the tunnel session");
        shiro_wipe(&copy, sizeof(copy));
        return -1;
    }
    shiro_wipe(&copy, sizeof(copy));
    return 0;
}
