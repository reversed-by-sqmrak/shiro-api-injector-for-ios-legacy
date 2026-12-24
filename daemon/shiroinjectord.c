#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "shiro_control.h"
#include "shiro_control_io.h"
#include "shiro_daemon.h"
#include "shiro_logger.h"
#include "shiro_paths.h"
#include "shiro_session.h"
#include "shiro_store.h"
#include "shiro_tunnel.h"
#include "shiro_version.h"

static volatile sig_atomic_t g_stop;

static void stop_signal(int signal_number) {
    (void)signal_number;
    g_stop = 1;
}

static void install_signals(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = stop_signal;
    sigemptyset(&action.sa_mask);
    (void)sigaction(SIGTERM, &action, NULL);
    (void)sigaction(SIGINT, &action, NULL);
    signal(SIGPIPE, SIG_IGN);
}

static int make_directory(const char *path, mode_t mode) {
    if (mkdir(path, mode) != 0 && errno != EEXIST) return -1;
    return chmod(path, mode) == 0 ? 0 : -1;
}

static int peer_allowed(int fd) {
#if defined(__APPLE__)
    uid_t uid = 0;
    gid_t gid = 0;
    return getpeereid(fd, &uid, &gid) == 0 && (uid == 0 || uid == 501);
#else
    struct ucred credentials;
    socklen_t length = sizeof(credentials);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) == 0 &&
           (credentials.uid == 0 || credentials.uid == 501);
#endif
}

static int create_listener(void) {
    int fd;
    struct sockaddr_un address;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    {
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) { close(fd); return -1; }
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (strlen(SHIRO_CONTROL_PATH) >= sizeof(address.sun_path)) { close(fd); return -1; }
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", SHIRO_CONTROL_PATH);
    unlink(SHIRO_CONTROL_PATH);
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) { close(fd); return -1; }
    if (chown(SHIRO_CONTROL_PATH, 0, 501) != 0 || chmod(SHIRO_CONTROL_PATH, 0660) != 0) {
        close(fd);
        unlink(SHIRO_CONTROL_PATH);
        return -1;
    }
    if (listen(fd, 8) != 0) { close(fd); unlink(SHIRO_CONTROL_PATH); return -1; }
    return fd;
}

static void serve_connection(int fd, shiro_daemon *daemon, uint8_t *request, uint8_t *response) {
    size_t request_len = 0, response_len = 0;
    if (!peer_allowed(fd)) return;
    if (shiro_control_read(fd, request, SHIRO_CONTROL_MAX, &request_len, 5000) != SHIRO_OK) return;
    if (shiro_control_handle(daemon, (const char *)request, request_len,
                             (char *)response, SHIRO_CONTROL_MAX, &response_len) == 0 && response_len) {
        if (shiro_control_write(fd, response, response_len, 10000) != SHIRO_OK) {
            shiro_log_line("control reply could not be written");
        }
    }
}

static int load_store(shiro_daemon *daemon) {
    char error[512] = "";
    shiro_status status = shiro_store_load(&daemon->store, SHIRO_STORE_PATH, error, sizeof(error));
    if (status == SHIRO_E_MALFORMED) {
        char preserved[700];
        time_t now = time(NULL);
        snprintf(preserved, sizeof(preserved), "%s.bad.%ld", SHIRO_STORE_PATH, (long)now);
        if (rename(SHIRO_STORE_PATH, preserved) == 0) {
            shiro_log_line("damaged profile store preserved as %s", preserved);
            status = shiro_store_load(&daemon->store, SHIRO_STORE_PATH, error, sizeof(error));
        } else {
            shiro_log_line("cannot preserve the damaged profile store: %s", strerror(errno));
            return -1;
        }
    }
    if (status != SHIRO_OK) {
        shiro_log_line("profile store could not be read: %s", error[0] ? error : shiro_status_name(status));
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    shiro_daemon daemon;
    uint8_t *request = NULL, *response = NULL;
    int listener = -1;
    int lock_fd = -1;
    int result = 1;
    if (argc == 2 && strcmp(argv[1], "--probe") == 0) {
        puts("shiroinjectord");
        return 0;
    }
    if (geteuid() != 0) { fprintf(stderr, "shiroinjectord requires root\n"); return 1; }
    umask(0077);
    if (make_directory(SHIRO_STATE_DIR, 0700) != 0 ||
        make_directory(SHIRO_CONTROL_DIR, 0755) != 0) {
        fprintf(stderr, "shiroinjectord: state directories are unavailable\n");
        return 1;
    }
    lock_fd = open(SHIRO_CONTROL_DIR "/daemon.lock", O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        fprintf(stderr, "shiroinjectord is already running\n");
        if (lock_fd >= 0) close(lock_fd);
        return 1;
    }
    shiro_log_line("shiroinjectord %s starting", SHIRO_VERSION);
    if (shiro_tunnel_recover(SHIRO_ROUTE_JOURNAL) != SHIRO_OK) {
        shiro_log_line("stale routes could not be recovered");
    }
    shiro_daemon_init(&daemon);
    if (load_store(&daemon) != 0) {
        shiro_daemon_destroy(&daemon);
        close(lock_fd);
        return 1;
    }
    daemon.session = shiro_session_create(daemon.store.auto_reconnect);
    if (!daemon.session) {
        shiro_log_line("cannot start the tunnel thread");
        goto done;
    }
    listener = create_listener();
    if (listener < 0) {
        shiro_log_line("cannot create the control socket: %s", strerror(errno));
        goto done;
    }
    request = malloc(SHIRO_CONTROL_MAX);
    response = malloc(SHIRO_CONTROL_MAX);
    if (!request || !response) {
        shiro_log_line("not enough memory for the control buffers");
        goto done;
    }
    install_signals();
    {
        int auto_connect;
        uint32_t selected;
        pthread_mutex_lock(&daemon.store_lock);
        auto_connect = daemon.store.auto_connect;
        selected = daemon.store.selected;
        pthread_mutex_unlock(&daemon.store_lock);
        if (auto_connect && selected) {
            char error[512] = "";
            if (shiro_daemon_connect_selected(&daemon, error, sizeof(error)) != 0) {
                shiro_log_line("startup connection was not started: %s", error[0] ? error : "no profile");
            }
        }
    }
    while (!g_stop) {
        struct pollfd descriptor;
        int rc;
        descriptor.fd = listener;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        rc = poll(&descriptor, 1, 500);
        if (rc < 0) {
            if (errno == EINTR) continue;
            shiro_log_line("control poll failed: %s", strerror(errno));
            break;
        }
        if (!rc) continue;
        if (descriptor.revents & (POLLERR | POLLNVAL)) break;
        for (;;) {
            int fd = accept(listener, NULL, NULL);
            if (fd < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                shiro_log_line("control accept failed: %s", strerror(errno));
                break;
            }
            serve_connection(fd, &daemon, request, response);
            close(fd);
        }
    }
    result = 0;
done:
    if (listener >= 0) {
        close(listener);
        unlink(SHIRO_CONTROL_PATH);
    }
    free(request);
    free(response);
    if (daemon.session) shiro_session_destroy(daemon.session);
    shiro_daemon_destroy(&daemon);
    if (lock_fd >= 0) close(lock_fd);
    shiro_log_line("shiroinjectord stopped");
    return result;
}
