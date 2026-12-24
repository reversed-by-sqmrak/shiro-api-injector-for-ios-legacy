#ifndef SHIRO_H2_H
#define SHIRO_H2_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_hpack.h"
#include "shiro_status.h"

/* one client connection carrying one extended CONNECT stream. it knows
   framing, flow control, hpack and the connect response status; it does not
   know tls, sockets, capsules or time. the caller owns the input and output
   bytes, which keeps the protocol testable without a network */

#define SHIRO_H2_STREAM_ID 1u
#define SHIRO_H2_MAX_FRAME 16384u
#define SHIRO_H2_OUT_MAX (96u * 1024u)
#define SHIRO_H2_SEND_MAX (128u * 1024u)
#define SHIRO_H2_HEADER_MAX 16384u

typedef struct shiro_h2_frame_header {
    const char *name;
    const char *value;
} shiro_h2_header;

typedef struct shiro_h2 {
    int64_t send_window;
    int64_t stream_send_window;
    uint32_t peer_initial_window;
    uint32_t peer_max_frame;
    uint8_t out[SHIRO_H2_OUT_MAX];
    size_t out_len;
    uint8_t send[SHIRO_H2_SEND_MAX];
    size_t send_len;
    uint8_t frame[SHIRO_H2_MAX_FRAME + 9u];
    size_t frame_len;
    uint8_t header_block[SHIRO_H2_HEADER_MAX];
    size_t header_len;
    int header_open;
    shiro_hpack hpack;
    int response_status;
    int closed;
    int goaway_error;
    int ping_inflight;
    int ping_acknowledged;
} shiro_h2;

void shiro_h2_init(shiro_h2 *h2);
/* writes the preface, settings and the connection receive window update */
shiro_status shiro_h2_begin(shiro_h2 *h2);
/* the extended CONNECT request. extra headers are ordinary request fields,
   for example cf-connect-proto and pq-enabled. they must not contain a line
   break and must not repeat a pseudo header */
shiro_status shiro_h2_request(shiro_h2 *h2, const char *authority, const char *scheme, const char *path,
                              const char *protocol, const shiro_h2_header *extra, size_t extra_count);
/* queues capsule bytes and writes as much DATA as the peer's windows allow.
   SHIRO_E_STATE until the connect response is a 2xx */
shiro_status shiro_h2_send_data(shiro_h2 *h2, const uint8_t *data, size_t len);
/* consumes arbitrary tls plaintext. the data callback receives each complete
   DATA frame payload, stripped of padding. it must not call back into h2 */
shiro_status shiro_h2_process(shiro_h2 *h2, const uint8_t *input, size_t len,
                              void (*data)(void *context, const uint8_t *bytes, size_t length), void *context);

const uint8_t *shiro_h2_output(shiro_h2 *h2, size_t *len);
/* removes bytes tls accepted and refills the output from queued DATA */
void shiro_h2_consume(shiro_h2 *h2, size_t len);

/* 1 when the connect response is 2xx and the stream is still open */
int shiro_h2_ready(const shiro_h2 *h2);
int shiro_h2_closed(const shiro_h2 *h2);
int shiro_h2_status(const shiro_h2 *h2);

shiro_status shiro_h2_ping(shiro_h2 *h2, const uint8_t payload[8]);

#endif
