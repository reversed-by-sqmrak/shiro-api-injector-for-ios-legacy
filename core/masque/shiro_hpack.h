#ifndef SHIRO_HPACK_H
#define SHIRO_HPACK_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* the response header block is decoded only to learn the :status of a
   connect-ip request, but the peer may use every hpack representation,
   huffman strings and the dynamic table. bounds apply to the table, to one
   header and to the list the caller gave */

#define SHIRO_HPACK_MAX_TABLE 4096u
#define SHIRO_HPACK_MAX_ENTRIES 32u
#define SHIRO_HPACK_NAME_MAX 256u
#define SHIRO_HPACK_VALUE_MAX 2048u
#define SHIRO_HPACK_MAX_HEADERS 64u

typedef struct shiro_hpack_header {
    char name[SHIRO_HPACK_NAME_MAX];
    char value[SHIRO_HPACK_VALUE_MAX];
} shiro_hpack_header;

typedef struct shiro_hpack_field {
    char name[SHIRO_HPACK_NAME_MAX];
    char value[SHIRO_HPACK_VALUE_MAX];
} shiro_hpack_field;

typedef struct shiro_hpack {
    shiro_hpack_field entries[SHIRO_HPACK_MAX_ENTRIES];
    size_t count;
    size_t size;
    size_t limit;
    size_t max;
} shiro_hpack;

void shiro_hpack_init(shiro_hpack *state);
/* limit is what the connection advertised. a peer update above it is a
   protocol error; updates below it only lower the active table maximum */
shiro_status shiro_hpack_set_limit(shiro_hpack *state, size_t limit);

/* decodes one complete header block into a caller supplied list. the dynamic
   table survives between blocks. a failed block leaves the table as the
   decoder left it, so the caller should close the connection on failure */
shiro_status shiro_hpack_decode(shiro_hpack *state, const uint8_t *block, size_t len,
                                shiro_hpack_header *headers, size_t max_headers, size_t *count);

/* appends one literal header field without indexing. no huffman, no dynamic
   entry: the client's request is small and an encoder that never indexes is
   easier to audit. *len is the current output length and is updated */
shiro_status shiro_hpack_put_literal(uint8_t *out, size_t cap, size_t *len, const char *name, const char *value);

#endif
