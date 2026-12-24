#include "shiro_warp_http.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shiro_bytes.h"
#include "shiro_https.h"
#include "shiro_paths.h"

#define REGISTRATION_TIMEOUT_MS 15000
#define ROOTS_MAX (512u * 1024u)

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static uint8_t *read_roots(size_t *length) {
    int fd;
    struct stat info;
    uint8_t *data;
    size_t used = 0;
    *length = 0;
    fd = open(SHIRO_ROOTS_PATH, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > (off_t)ROOTS_MAX) {
        close(fd);
        return NULL;
    }
    data = malloc((size_t)info.st_size + 1);
    if (!data) { close(fd); return NULL; }
    while (used < (size_t)info.st_size) {
        ssize_t n = read(fd, data + used, (size_t)info.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { free(data); close(fd); return NULL; }
        used += (size_t)n;
    }
    close(fd);
    data[used] = '\0';
    *length = used;
    return data;
}

shiro_status shiro_warp_http_call(void *context, const char *method, const char *path,
                                  const char *bearer, const char *body, size_t body_len,
                                  int *http_status, uint8_t **response, size_t *response_len,
                                  char *error, size_t error_cap) {
    static const char *const base_headers[] = {
        "Content-Type: application/json; charset=UTF-8",
        "User-Agent: okhttp/3.12.1",
        "CF-Client-Version: a-6.38-4471",
        NULL
    };
    static const struct { const char *host; int split; } hosts[] = {
        {"api.devices.cloudflare.com", 0},
        {"api.cloudflareclient.com", 0},
        {"api.cloudflareclient.com", 1}
    };
    uint8_t *roots = NULL;
    size_t roots_len = 0;
    const char *headers[6];
    char authorization[SHIRO_ACCOUNT_TOKEN_MAX + 16];
    shiro_status last = SHIRO_E_IO;
    size_t i;
    (void)context;
    if (http_status) *http_status = 0;
    if (response) *response = NULL;
    if (response_len) *response_len = 0;
    if (!path || !method || !response || !response_len) return SHIRO_E_ARG;
    roots = read_roots(&roots_len);
    if (!roots) { set_error(error, error_cap, "registration trust roots are unavailable"); return SHIRO_E_NOTFOUND; }
    headers[0] = base_headers[0];
    headers[1] = base_headers[1];
    headers[2] = base_headers[2];
    if (bearer && bearer[0]) {
        snprintf(authorization, sizeof(authorization), "Authorization: %s", bearer);
        headers[3] = authorization;
        headers[4] = NULL;
    } else {
        headers[3] = NULL;
    }
    for (i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i) {
        shiro_https_request request;
        shiro_https_response answer;
        shiro_status status;
        memset(&request, 0, sizeof(request));
        memset(&answer, 0, sizeof(answer));
        request.method = method;
        request.host = hosts[i].host;
        request.port = 443;
        request.path = path;
        request.headers = headers;
        request.body = (const uint8_t *)body;
        request.body_len = body_len;
        request.roots_pem = (const char *)roots;
        request.roots_len = roots_len;
        request.split_hello = hosts[i].split;
        request.timeout_ms = REGISTRATION_TIMEOUT_MS;
        status = shiro_https_post(&request, &answer);
        if (status == SHIRO_OK) {
            uint8_t *copy = NULL;
            if (answer.body_len) {
                copy = malloc(answer.body_len);
                if (!copy) { shiro_https_response_free(&answer); free(roots); return SHIRO_E_NOMEM; }
                memcpy(copy, answer.body, answer.body_len);
            }
            if (http_status) *http_status = answer.status;
            *response = copy;
            *response_len = answer.body_len;
            shiro_https_response_free(&answer);
            free(roots);
            return SHIRO_OK;
        }
        if (error && error_cap) {
            snprintf(error, error_cap, "registration %s failed: %s (%s)", hosts[i].host,
                     shiro_status_name(status), answer.stage ? answer.stage : "network");
        }
        last = status;
        shiro_https_response_free(&answer);
    }
    free(roots);
    return last;
}
