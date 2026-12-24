#ifndef SHIRO_VARINT_H
#define SHIRO_VARINT_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* quic variable length integers, used by the http capsule framing and by the
   address capsules of connect-ip. eight bytes is the hard maximum and the top
   two bits of the first byte choose the length */
#define SHIRO_VARINT_MAX_BYTES 8u
#define SHIRO_VARINT_MAX_VALUE ((1ull << 62) - 1ull)

size_t shiro_varint_len(uint64_t value);
/* writes a minimal encoding, returns the number of bytes or 0 when it does not fit */
size_t shiro_varint_put(uint8_t *out, size_t cap, uint64_t value);
/* consumes one integer at *pos. non-minimal forms are accepted because a peer
   may produce them, but any form over eight bytes or above the 62 bit range
   is malformed */
shiro_status shiro_varint_get(const uint8_t *data, size_t len, size_t *pos, uint64_t *value);

#endif
