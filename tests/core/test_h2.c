#include <string.h>

#include "test_util.h"
#include "shiro_h2.h"

static void frame(unsigned char *out, size_t *len, uint8_t type, uint8_t flags, uint32_t stream,
                  const unsigned char *payload, size_t payload_len) {
    size_t offset = *len;
    out[offset++] = (unsigned char)(payload_len >> 16);
    out[offset++] = (unsigned char)(payload_len >> 8);
    out[offset++] = (unsigned char)payload_len;
    out[offset++] = type;
    out[offset++] = flags;
    out[offset++] = (unsigned char)(stream >> 24);
    out[offset++] = (unsigned char)(stream >> 16);
    out[offset++] = (unsigned char)(stream >> 8);
    out[offset++] = (unsigned char)stream;
    if (payload_len) memcpy(out + offset, payload, payload_len);
    *len = offset + payload_len;
}

static size_t data_count;
static unsigned char data_copy[64];
static size_t data_copy_len;

static void on_data(void *context, const unsigned char *bytes, size_t length) {
    (void)context;
    ++data_count;
    if (length <= sizeof(data_copy) - data_copy_len) {
        memcpy(data_copy + data_copy_len, bytes, length);
        data_copy_len += length;
    }
}

static int has_frame(const unsigned char *out, size_t length, uint8_t type, uint8_t flags, const unsigned char *payload, size_t payload_len) {
    size_t pos = 0;
    while (pos + 9 <= length) {
        size_t length_field = ((size_t)out[pos] << 16) | ((size_t)out[pos + 1] << 8) | out[pos + 2];
        uint8_t type_field = out[pos + 3], flags_field = out[pos + 4];
        if (type_field == type && flags_field == flags && length_field >= payload_len &&
            (payload_len == 0 || memcmp(out + pos + 9, payload, payload_len) == 0)) return 1;
        pos += 9 + length_field;
    }
    return 0;
}

int main(void) {
    shiro_h2 h2;
    unsigned char server[256];
    size_t server_len = 0, output_len = 0;
    const unsigned char *output;
    const uint8_t ping[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const unsigned char status[] = {0x88};
    const unsigned char data[] = {'h', 'e', 'l', 'l', 'o'};
    shiro_h2_init(&h2);
    CHECK_INT(shiro_h2_begin(&h2), SHIRO_OK);
    output = shiro_h2_output(&h2, &output_len);
    CHECK(output_len > 24);
    CHECK(memcmp(output, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0);
    shiro_h2_consume(&h2, output_len);
    CHECK_INT(shiro_h2_send_data(&h2, data, sizeof(data)), SHIRO_E_STATE);
    CHECK_INT(shiro_h2_request(&h2, "cloudflareaccess.com", "https", "/", "cf-connect-ip", NULL, 0), SHIRO_OK);
    output = shiro_h2_output(&h2, &output_len);
    CHECK(output_len > 0);
    shiro_h2_consume(&h2, output_len);
    frame(server, &server_len, 0x4, 0, 0, NULL, 0);
    CHECK_INT(shiro_h2_process(&h2, server, server_len, on_data, NULL), SHIRO_OK);
    output = shiro_h2_output(&h2, &output_len);
    CHECK(has_frame(output, output_len, 0x4, 0x1, NULL, 0));
    shiro_h2_consume(&h2, output_len);
    server_len = 0;
    frame(server, &server_len, 0x1, 0x4, 1, status, sizeof(status));
    CHECK_INT(shiro_h2_process(&h2, server, server_len, on_data, NULL), SHIRO_OK);
    CHECK(shiro_h2_ready(&h2));
    CHECK_INT(shiro_h2_status(&h2), 200);
    server_len = 0;
    frame(server, &server_len, 0x0, 0, 1, (const unsigned char *)"payload", 7);
    CHECK_INT(shiro_h2_process(&h2, server, (size_t)server_len, on_data, NULL), SHIRO_OK);
    CHECK_INT(data_count, 1);
    CHECK(data_copy_len == 7 && memcmp(data_copy, "payload", 7) == 0);
    output = shiro_h2_output(&h2, &output_len);
    shiro_h2_consume(&h2, output_len);
    CHECK_INT(shiro_h2_send_data(&h2, data, sizeof(data)), SHIRO_OK);
    output = shiro_h2_output(&h2, &output_len);
    CHECK(has_frame(output, output_len, 0x0, 0, data, sizeof(data)));
    shiro_h2_consume(&h2, output_len);
    server_len = 0;
    frame(server, &server_len, 0x6, 0, 0, ping, sizeof(ping));
    CHECK_INT(shiro_h2_process(&h2, server, server_len, on_data, NULL), SHIRO_OK);
    output = shiro_h2_output(&h2, &output_len);
    CHECK(has_frame(output, output_len, 0x6, 0x1, ping, sizeof(ping)));
    shiro_h2_consume(&h2, output_len);
    CHECK_INT(shiro_h2_ping(&h2, ping), SHIRO_OK);
    output = shiro_h2_output(&h2, &output_len);
    CHECK(has_frame(output, output_len, 0x6, 0, ping, sizeof(ping)));
    shiro_h2_consume(&h2, output_len);
    {
        unsigned char goaway[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        server_len = 0;
        frame(server, &server_len, 0x7, 0, 0, goaway, sizeof(goaway));
        CHECK_INT(shiro_h2_process(&h2, server, server_len, on_data, NULL), SHIRO_OK);
        CHECK(shiro_h2_closed(&h2));
    }
    puts("h2 ok");
    return 0;
}
