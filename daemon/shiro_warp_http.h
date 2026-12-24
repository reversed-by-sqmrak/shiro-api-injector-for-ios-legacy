#ifndef SHIRO_WARP_HTTP_H
#define SHIRO_WARP_HTTP_H

#include "shiro_register.h"

/* the production transport for the two cloudflare registration calls. a
   device registration must verify the api host against the bundled roots; a
   system trust store on ios 5 does not carry the current chains */

shiro_status shiro_warp_http_call(void *context, const char *method, const char *path,
                                  const char *bearer, const char *body, size_t body_len,
                                  int *http_status, uint8_t **response, size_t *response_len,
                                  char *error, size_t error_cap);

#endif
