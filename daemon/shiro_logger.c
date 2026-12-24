#include "shiro_logger.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "shiro_log.h"
#include "shiro_paths.h"

#define SHIRO_LOG_FILE_LIMIT (256u * 1024u)

static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;

void shiro_log_line(const char *format, ...) {
    char line[1200];
    char message[1024];
    struct timeval tv;
    struct tm timeinfo;
    time_t now = time(NULL);
    va_list args;
    int length;
    if (!format) return;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (!gmtime_r(&now, &timeinfo)) {
        memset(&timeinfo, 0, sizeof(timeinfo));
    }
    (void)gettimeofday(&tv, NULL);
    length = snprintf(line, sizeof(line), "%04d-%02d-%02dT%02d:%02d:%02d.%03d+00:00 %s\n",
                      timeinfo.tm_year + 1900, timeinfo.tm_mon + 1, timeinfo.tm_mday,
                      timeinfo.tm_hour, timeinfo.tm_min, timeinfo.tm_sec, (int)(tv.tv_usec / 1000), message);
    if (length < 0) return;
    if ((size_t)length >= sizeof(line)) length = (int)sizeof(line) - 1;
    pthread_mutex_lock(&log_lock);
    (void)shiro_log_append(SHIRO_LOG_PATH, line, (size_t)length, SHIRO_LOG_FILE_LIMIT);
    pthread_mutex_unlock(&log_lock);
}

int shiro_log_tail(char *out, size_t cap) {
    int fd;
    struct stat info;
    off_t start;
    size_t used = 0;
    if (!out || !cap) return -1;
    out[0] = '\0';
    pthread_mutex_lock(&log_lock);
    fd = open(SHIRO_LOG_PATH, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        pthread_mutex_unlock(&log_lock);
        return errno == ENOENT ? 0 : -1;
    }
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        close(fd);
        pthread_mutex_unlock(&log_lock);
        return -1;
    }
    start = info.st_size > (off_t)(cap - 1) ? info.st_size - (off_t)(cap - 1) : 0;
    if (lseek(fd, start, SEEK_SET) < 0) {
        close(fd);
        pthread_mutex_unlock(&log_lock);
        return -1;
    }
    while (used < cap - 1) {
        ssize_t n = read(fd, out + used, cap - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); pthread_mutex_unlock(&log_lock); out[0] = '\0'; return -1; }
        if (n == 0) break;
        used += (size_t)n;
    }
    close(fd);
    out[used] = '\0';
    pthread_mutex_unlock(&log_lock);
    if (start > 0) {
        char *newline = strchr(out, '\n');
        if (newline) {
            size_t shift = (size_t)(newline - out) + 1;
            memmove(out, out + shift, used - shift + 1);
        }
    }
    return (int)strlen(out);
}

int shiro_log_clear(void) {
    int fd;
    int result = 0;
    pthread_mutex_lock(&log_lock);
    fd = open(SHIRO_LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) result = -1;
    else {
        if (fchmod(fd, 0600) != 0) result = -1;
        if (close(fd) != 0) result = -1;
    }
    if (unlink(SHIRO_LOG_PATH ".1") != 0 && errno != ENOENT) result = -1;
    pthread_mutex_unlock(&log_lock);
    return result;
}
