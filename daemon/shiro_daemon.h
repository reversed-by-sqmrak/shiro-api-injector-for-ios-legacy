#ifndef SHIRO_DAEMON_H
#define SHIRO_DAEMON_H

#include <pthread.h>

#include "shiro_session.h"
#include "shiro_store.h"

/* the store belongs to the control thread, the tunnel to the session thread.
   nothing else is shared, and the profile is copied before it crosses that
   boundary */

typedef struct shiro_daemon {
    shiro_store store;
    pthread_mutex_t store_lock;
    shiro_session *session;
} shiro_daemon;

void shiro_daemon_init(shiro_daemon *daemon);
void shiro_daemon_destroy(shiro_daemon *daemon);

/* copies the selected profile under the store lock and asks the session for a
   connection. an empty selection or a session that is already wanted fails */
int shiro_daemon_connect_selected(shiro_daemon *daemon, char *error, size_t error_cap);

#endif
