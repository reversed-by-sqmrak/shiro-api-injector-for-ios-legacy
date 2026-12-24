#ifndef SHIRO_LOGGER_H
#define SHIRO_LOGGER_H

#include <stddef.h>

/* the daemon log has one owner and is bounded. lines never carry keys,
   tokens, addresses of the peer or packet contents */
void shiro_log_line(const char *format, ...);

/* the tail fits cap, starts on a line boundary and is nul terminated.
   returns the length or -1 when the file cannot be read */
int shiro_log_tail(char *out, size_t cap);
/* removes both current and rotated files; returns 0 or -1 */
int shiro_log_clear(void);

#endif
