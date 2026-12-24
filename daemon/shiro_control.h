#ifndef SHIRO_CONTROL_H
#define SHIRO_CONTROL_H

#include <stddef.h>

#include "shiro_daemon.h"

/* one length-framed json request to one json reply. the caller owns the
   socket framing, the uid check and the timeouts. the reply is always a json
   object, including when the command failed */

int shiro_control_handle(shiro_daemon *daemon, const char *request, size_t request_len,
                         char *response, size_t response_cap, size_t *response_len);

#endif
