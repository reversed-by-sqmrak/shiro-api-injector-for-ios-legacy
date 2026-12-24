#include "shiro_hpack.h"

#include <stdio.h>
#include <string.h>

#include "shiro_hpack_tables.h"

typedef struct huff_node {
    int child[2];
    int symbol;
} huff_node;

static int copy_field(char *out, size_t cap, const uint8_t *data, size_t len) {
    if (len >= cap) return -1;
    if (memchr(data, 0, len)) return -1;
    memcpy(out, data, len);
    out[len] = '\0';
    return 0;
}

void shiro_hpack_init(shiro_hpack *state) {
    if (!state) return;
    memset(state, 0, sizeof(*state));
    state->limit = SHIRO_HPACK_MAX_TABLE;
    state->max = SHIRO_HPACK_MAX_TABLE;
}

static void evict_to(shiro_hpack *state, size_t target);

shiro_status shiro_hpack_set_limit(shiro_hpack *state, size_t limit) {
    if (!state) return SHIRO_E_ARG;
    if (limit > SHIRO_HPACK_MAX_TABLE) return SHIRO_E_LIMIT;
    state->limit = limit;
    if (state->max > limit) {
        state->max = limit;
        evict_to(state, state->max);
    }
    return SHIRO_OK;
}

static void evict_to(shiro_hpack *state, size_t target) {
    while (state->count && state->size > target) {
        --state->count;
        state->size -= strlen(state->entries[state->count].name) + strlen(state->entries[state->count].value) + 32u;
    }
}

static shiro_status add_entry(shiro_hpack *state, const char *name, const char *value) {
    size_t entry_size = strlen(name) + strlen(value) + 32u;
    if (entry_size > state->max) {
        state->count = 0;
        state->size = 0;
        return SHIRO_OK;
    }
    evict_to(state, state->max - entry_size);
    if (state->count >= SHIRO_HPACK_MAX_ENTRIES) return SHIRO_E_LIMIT;
    memmove(&state->entries[1], &state->entries[0], state->count * sizeof(state->entries[0]));
    memcpy(state->entries[0].name, name, strlen(name) + 1);
    memcpy(state->entries[0].value, value, strlen(value) + 1);
    ++state->count;
    state->size += entry_size;
    return SHIRO_OK;
}

static shiro_status decode_integer(const uint8_t *data, size_t len, size_t *pos, unsigned prefix_bits, uint64_t *out) {
    uint64_t value;
    unsigned mask;
    if (!data || !pos || !out) return SHIRO_E_ARG;
    if (*pos >= len || prefix_bits == 0 || prefix_bits > 8) return SHIRO_E_MALFORMED;
    mask = (1u << prefix_bits) - 1u;
    value = data[*pos] & mask;
    ++*pos;
    if (value < mask) { *out = value; return SHIRO_OK; }
    {
        uint64_t shift = 0;
        for (;;) {
            if (*pos >= len) return SHIRO_E_MALFORMED;
            if (shift > 28) return SHIRO_E_LIMIT;
            value += (uint64_t)(data[*pos] & 0x7fu) << shift;
            if (value > UINT32_MAX) return SHIRO_E_LIMIT;
            if (!(data[*pos] & 0x80)) { ++*pos; break; }
            ++*pos;
            shift += 7;
        }
    }
    *out = value;
    return SHIRO_OK;
}

static shiro_status build_huffman_tree(huff_node *nodes, size_t cap, int *root) {
    size_t used = 1, i;
    if (!nodes || !root || cap < 2) return SHIRO_E_ARG;
    nodes[0].child[0] = nodes[0].child[1] = -1;
    nodes[0].symbol = -1;
    *root = 0;
    for (i = 0; i < 257; ++i) {
        uint32_t code = shiro_hpack_huffman[i].code;
        unsigned bit, length = shiro_hpack_huffman[i].len;
        int node = *root;
        for (bit = length; bit > 0; --bit) {
            unsigned direction = (code >> (bit - 1)) & 1u;
            int next = nodes[node].child[direction];
            if (next < 0) {
                if (used >= cap) return SHIRO_E_LIMIT;
                next = (int)used++;
                nodes[next].child[0] = nodes[next].child[1] = -1;
                nodes[next].symbol = -1;
                nodes[node].child[direction] = next;
            }
            node = next;
        }
        if (nodes[node].symbol >= 0) return SHIRO_E_MALFORMED;
        nodes[node].symbol = (int)i;
    }
    return SHIRO_OK;
}

static shiro_status huffman_decode(const uint8_t *data, size_t len, char *out, size_t cap, size_t *out_len) {
    huff_node nodes[600];
    int root = 0;
    size_t pos, used = 0;
    int node = 0;
    unsigned pending = 0;
    int only_ones = 1;
    shiro_status status;
    if (!data || !out || !out_len) return SHIRO_E_ARG;
    *out_len = 0;
    status = build_huffman_tree(nodes, sizeof(nodes) / sizeof(nodes[0]), &root);
    if (status != SHIRO_OK) return status;
    node = root;
    for (pos = 0; pos < len; ++pos) {
        unsigned bit;
        for (bit = 8; bit > 0; --bit) {
            unsigned direction = (data[pos] >> (bit - 1)) & 1u;
            int next;
            if (direction == 0) only_ones = 0;
            ++pending;
            next = nodes[node].child[direction];
            if (next < 0) return SHIRO_E_MALFORMED;
            node = next;
            if (nodes[node].symbol >= 0) {
                int symbol = nodes[node].symbol;
                if (symbol == 256) return SHIRO_E_MALFORMED;
                if (used + 1 >= cap) return SHIRO_E_LIMIT;
                out[used++] = (char)symbol;
                node = root;
                pending = 0;
                only_ones = 1;
            }
        }
    }
    if (node != root) {
        if (pending > 7 || !only_ones) return SHIRO_E_MALFORMED;
    }
    if (used >= cap) return SHIRO_E_LIMIT;
    out[used] = '\0';
    *out_len = used;
    return SHIRO_OK;
}

static shiro_status decode_string(const uint8_t *data, size_t len, size_t *pos, char *out, size_t cap, size_t *out_len) {
    uint64_t length;
    int huffman;
    const uint8_t *bytes;
    if (*pos >= len) return SHIRO_E_MALFORMED;
    huffman = (data[*pos] & 0x80) != 0;
    {
        shiro_status status = decode_integer(data, len, pos, 7, &length);
        if (status != SHIRO_OK) return status;
    }
    if (length > len - *pos || length > cap) return length > cap ? SHIRO_E_LIMIT : SHIRO_E_MALFORMED;
    bytes = data + *pos;
    *pos += (size_t)length;
    if (huffman) return huffman_decode(bytes, (size_t)length, out, cap, out_len);
    if (copy_field(out, cap, bytes, (size_t)length) != 0) return SHIRO_E_LIMIT;
    *out_len = (size_t)length;
    return SHIRO_OK;
}

static int indexed_field(const shiro_hpack *state, uint64_t index, shiro_hpack_field *out) {
    if (!state || !out) return 0;
    if (index >= 1 && index <= 61) {
        snprintf(out->name, sizeof(out->name), "%s", shiro_hpack_static_table[index].name);
        snprintf(out->value, sizeof(out->value), "%s", shiro_hpack_static_table[index].value);
        return 1;
    }
    if (index >= 62 && index < 62 + state->count) {
        *out = state->entries[index - 62];
        return 1;
    }
    return 0;
}

static shiro_status read_name(const shiro_hpack *state, const uint8_t *block, size_t len, size_t *pos,
                              unsigned prefix, char *out, size_t cap) {
    uint64_t index;
    size_t name_len = 0;
    shiro_status status = decode_integer(block, len, pos, prefix, &index);
    if (status != SHIRO_OK) return status;
    if (index) {
        shiro_hpack_field field;
        if (!indexed_field(state, index, &field)) return SHIRO_E_MALFORMED;
        return copy_field(out, cap, (const uint8_t *)field.name, strlen(field.name)) == 0 ? SHIRO_OK : SHIRO_E_LIMIT;
    }
    return decode_string(block, len, pos, out, cap, &name_len);
}

shiro_status shiro_hpack_decode(shiro_hpack *state, const uint8_t *block, size_t len,
                                shiro_hpack_header *headers, size_t max_headers, size_t *count) {
    size_t pos = 0, used = 0;
    if (!state || !block || !headers || !count) return SHIRO_E_ARG;
    *count = 0;
    while (pos < len) {
        uint8_t first = block[pos];
        shiro_status status;
        if (first & 0x80) {
            uint64_t index;
            shiro_hpack_field field;
            status = decode_integer(block, len, &pos, 7, &index);
            if (status != SHIRO_OK) return status;
            if (!indexed_field(state, index, &field)) return SHIRO_E_MALFORMED;
            if (used >= max_headers || used >= SHIRO_HPACK_MAX_HEADERS) return SHIRO_E_LIMIT;
            memcpy(headers[used].name, field.name, strlen(field.name) + 1);
            memcpy(headers[used].value, field.value, strlen(field.value) + 1);
            ++used;
        } else if ((first & 0xc0) == 0x40 || (first & 0xf0) == 0x00 || (first & 0xf0) == 0x10) {
            char name[SHIRO_HPACK_NAME_MAX], value[SHIRO_HPACK_VALUE_MAX];
            size_t value_len = 0;
            unsigned prefix = (first & 0xc0) == 0x40 ? 6u : 4u;
            int add = (first & 0xc0) == 0x40;
            status = read_name(state, block, len, &pos, prefix, name, sizeof(name));
            if (status != SHIRO_OK) return status;
            status = decode_string(block, len, &pos, value, sizeof(value), &value_len);
            if (status != SHIRO_OK) return status;
            if (used >= max_headers || used >= SHIRO_HPACK_MAX_HEADERS) return SHIRO_E_LIMIT;
            memcpy(headers[used].name, name, strlen(name) + 1);
            memcpy(headers[used].value, value, value_len + 1);
            ++used;
            if (add) {
                status = add_entry(state, name, value);
                if (status != SHIRO_OK) return status;
            }
        } else if ((first & 0xe0) == 0x20) {
            uint64_t size;
            status = decode_integer(block, len, &pos, 5, &size);
            if (status != SHIRO_OK) return status;
            if (size > state->limit || size > SHIRO_HPACK_MAX_TABLE) return SHIRO_E_MALFORMED;
            state->max = (size_t)size;
            evict_to(state, state->max);
        } else {
            return SHIRO_E_MALFORMED;
        }
    }
    *count = used;
    return SHIRO_OK;
}

static shiro_status put_string(uint8_t *out, size_t cap, size_t *len, const char *text) {
    size_t length = strlen(text);
    size_t pos = *len;
    size_t remaining;
    if (length > 0x7fffffffu) return SHIRO_E_LIMIT;
    if (pos >= cap) return SHIRO_E_LIMIT;
    remaining = length;
    if (remaining < 127u) {
        out[pos++] = (uint8_t)remaining;
    } else {
        out[pos++] = 0x7fu;
        remaining -= 127u;
        while (remaining >= 128u) {
            if (pos >= cap) return SHIRO_E_LIMIT;
            out[pos++] = (uint8_t)((remaining & 0x7fu) | 0x80u);
            remaining >>= 7;
        }
        if (pos >= cap) return SHIRO_E_LIMIT;
        out[pos++] = (uint8_t)remaining;
    }
    if (length > cap - pos) return SHIRO_E_LIMIT;
    memcpy(out + pos, text, length);
    pos += length;
    *len = pos;
    return SHIRO_OK;
}

shiro_status shiro_hpack_put_literal(uint8_t *out, size_t cap, size_t *len, const char *name, const char *value) {
    size_t before;
    shiro_status status;
    if (!out || !len || !name || !value) return SHIRO_E_ARG;
    if (*len >= cap) return SHIRO_E_LIMIT;
    before = *len;
    out[(*len)++] = 0x00;
    status = put_string(out, cap, len, name);
    if (status != SHIRO_OK) { *len = before; return status; }
    status = put_string(out, cap, len, value);
    if (status != SHIRO_OK) { *len = before; return status; }
    return SHIRO_OK;
}
