#ifndef SHIRO_BASE64_H
#define SHIRO_BASE64_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* strict rfc 4648 base64 with padding. no white space, no missing padding,
   no stray bits in the last character. the output is always nul terminated
   when it fits, and the caller still gets the exact length */
shiro_status shiro_base64_encode(const uint8_t *data, size_t len, char *out, size_t cap, size_t *out_len);
shiro_status shiro_base64_decode(const char *text, size_t text_len, uint8_t *out, size_t cap, size_t *out_len);

#endif
