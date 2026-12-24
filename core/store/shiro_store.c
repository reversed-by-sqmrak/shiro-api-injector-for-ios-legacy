#include "shiro_store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shiro_bytes.h"
#include "shiro_ip.h"
#include "shiro_json.h"

#define STORE_VERSION 1

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static int store_load_json(const char *text, size_t len, shiro_store *store) {
    shiro_json_doc *doc = NULL;
    const shiro_json *root, *array, *node;
    int64_t version = 0, selected = 0, next_id = 0;
    int auto_connect = 0, auto_reconnect = 0;
    size_t count = 0;
    if (shiro_json_parse(text, len, &doc) != SHIRO_OK) return -1;
    root = shiro_json_root(doc);
    if (!root || shiro_json_kind(root) != SHIRO_JSON_OBJECT) goto fail;
    if (shiro_json_int(shiro_json_get(root, "version"), &version) != SHIRO_OK || version != STORE_VERSION) goto fail;
    array = shiro_json_get(root, "profiles");
    if (!array || shiro_json_kind(array) != SHIRO_JSON_ARRAY) goto fail;
    for (node = shiro_json_first(array); node; node = shiro_json_next(node)) {
        shiro_profile profile;
        size_t i;
        if (count >= SHIRO_PROFILE_MAX) goto fail;
        if (shiro_profile_from_json_node(node, &profile) != SHIRO_OK || profile.id == 0) goto fail;
        for (i = 0; i < count; ++i) if (store->profiles[i].id == profile.id) goto fail;
        store->profiles[count++] = profile;
    }
    store->count = count;
    if (shiro_json_get(root, "selected")) {
        const shiro_json *value = shiro_json_get(root, "selected");
        if (shiro_json_int(value, &selected) != SHIRO_OK || selected < 0 || selected > UINT32_MAX) goto fail;
        store->selected = (uint32_t)selected;
    }
    if (shiro_json_get(root, "next_id")) {
        const shiro_json *value = shiro_json_get(root, "next_id");
        if (shiro_json_int(value, &next_id) != SHIRO_OK || next_id < 1 || next_id > UINT32_MAX) goto fail;
        store->next_id = (uint32_t)next_id;
    }
    if (shiro_json_get(root, "auto_connect")) {
        if (shiro_json_bool(shiro_json_get(root, "auto_connect"), &auto_connect) != SHIRO_OK) goto fail;
        store->auto_connect = auto_connect != 0;
    }
    if (shiro_json_get(root, "auto_reconnect")) {
        if (shiro_json_bool(shiro_json_get(root, "auto_reconnect"), &auto_reconnect) != SHIRO_OK) goto fail;
        store->auto_reconnect = auto_reconnect != 0;
    }
    if (store->selected && !shiro_store_find(store, store->selected)) store->selected = 0;
    {
        uint32_t highest = 0;
        size_t i;
        for (i = 0; i < store->count; ++i) if (store->profiles[i].id > highest) highest = store->profiles[i].id;
        if (store->next_id <= highest) store->next_id = highest + 1;
        if (store->next_id == 0) store->next_id = 1;
    }
    shiro_json_free(doc);
    return 0;
fail:
    shiro_json_free(doc);
    return -1;
}

shiro_status shiro_store_load(shiro_store *store, const char *path, char *error, size_t error_cap) {
    char *text = NULL;
    int fd;
    struct stat info;
    size_t used = 0;
    shiro_status status;
    if (!store || !path || !path[0]) return SHIRO_E_ARG;
    memset(store, 0, sizeof(*store));
    store->next_id = 1;
    store->auto_connect = 1;
    store->auto_reconnect = 1;
    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) return SHIRO_OK;
        set_error(error, error_cap, "cannot open the profile store");
        return SHIRO_E_STORAGE;
    }
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0 || info.st_size > (off_t)SHIRO_STORE_FILE_MAX) {
        close(fd);
        set_error(error, error_cap, "the profile store is not a regular file within its size limit");
        return SHIRO_E_MALFORMED;
    }
    text = malloc(SHIRO_STORE_FILE_MAX + 1);
    if (!text) { close(fd); return SHIRO_E_NOMEM; }
    for (;;) {
        ssize_t n = read(fd, text + used, SHIRO_STORE_FILE_MAX - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); free(text); set_error(error, error_cap, "cannot read the profile store"); return SHIRO_E_IO; }
        if (n == 0) break;
        used += (size_t)n;
        if (used == SHIRO_STORE_FILE_MAX) { close(fd); free(text); set_error(error, error_cap, "the profile store is too large"); return SHIRO_E_LIMIT; }
    }
    close(fd);
    if (store_load_json(text, used, store) != 0) {
        shiro_wipe(text, SHIRO_STORE_FILE_MAX);
        free(text);
        memset(store, 0, sizeof(*store));
        set_error(error, error_cap, "the profile store is damaged");
        return SHIRO_E_MALFORMED;
    }
    shiro_wipe(text, SHIRO_STORE_FILE_MAX);
    free(text);
    status = SHIRO_OK;
    return status;
}

shiro_status shiro_store_save(const shiro_store *store, const char *path, char *error, size_t error_cap) {
    char *text;
    char temporary[1024];
    shiro_json_out writer;
    size_t len = 0, i, done = 0;
    int fd, n;
    shiro_status status;
    if (!store || !path || !path[0]) return SHIRO_E_ARG;
    n = snprintf(temporary, sizeof(temporary), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(temporary)) { set_error(error, error_cap, "the profile store path is too long"); return SHIRO_E_LIMIT; }
    text = malloc(SHIRO_STORE_FILE_MAX + 1);
    if (!text) return SHIRO_E_NOMEM;
    shiro_json_out_init(&writer, text, SHIRO_STORE_FILE_MAX);
    shiro_json_out_object(&writer);
    shiro_json_out_key(&writer, "version");
    shiro_json_out_int(&writer, STORE_VERSION);
    shiro_json_out_key(&writer, "selected");
    shiro_json_out_int(&writer, store->selected);
    shiro_json_out_key(&writer, "next_id");
    shiro_json_out_int(&writer, store->next_id);
    shiro_json_out_key(&writer, "auto_connect");
    shiro_json_out_bool(&writer, store->auto_connect);
    shiro_json_out_key(&writer, "auto_reconnect");
    shiro_json_out_bool(&writer, store->auto_reconnect);
    shiro_json_out_key(&writer, "profiles");
    shiro_json_out_array(&writer);
    for (i = 0; i < store->count; ++i) shiro_profile_write_json(&writer, &store->profiles[i]);
    shiro_json_out_end(&writer);
    shiro_json_out_end(&writer);
    status = shiro_json_out_finish(&writer, &len);
    if (status != SHIRO_OK) {
        shiro_wipe(text, SHIRO_STORE_FILE_MAX);
        free(text);
        set_error(error, error_cap, "cannot encode the profile store");
        return status;
    }
    fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        shiro_wipe(text, SHIRO_STORE_FILE_MAX);
        free(text);
        set_error(error, error_cap, "cannot write the profile store");
        return SHIRO_E_STORAGE;
    }
    while (done < len) {
        ssize_t count = write(fd, text + done, len - done);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { close(fd); unlink(temporary); shiro_wipe(text, SHIRO_STORE_FILE_MAX); free(text); set_error(error, error_cap, "cannot write the profile store"); return SHIRO_E_STORAGE; }
        done += (size_t)count;
    }
    if (fsync(fd) != 0 || fchmod(fd, 0600) != 0 || close(fd) != 0) {
        unlink(temporary);
        shiro_wipe(text, SHIRO_STORE_FILE_MAX);
        free(text);
        set_error(error, error_cap, "cannot flush the profile store");
        return SHIRO_E_STORAGE;
    }
    if (rename(temporary, path) != 0) {
        unlink(temporary);
        shiro_wipe(text, SHIRO_STORE_FILE_MAX);
        free(text);
        set_error(error, error_cap, "cannot replace the profile store");
        return SHIRO_E_STORAGE;
    }
    shiro_wipe(text, SHIRO_STORE_FILE_MAX);
    free(text);
    return SHIRO_OK;
}

const shiro_profile *shiro_store_find(const shiro_store *store, uint32_t id) {
    size_t i;
    if (!store || !id) return NULL;
    for (i = 0; i < store->count; ++i) if (store->profiles[i].id == id) return &store->profiles[i];
    return NULL;
}

const shiro_profile *shiro_store_selected(const shiro_store *store) {
    return store ? shiro_store_find(store, store->selected) : NULL;
}

shiro_status shiro_store_add(shiro_store *store, const shiro_profile *profile, uint32_t *id) {
    uint32_t assigned;
    if (id) *id = 0;
    if (!store || !profile) return SHIRO_E_ARG;
    if (store->count >= SHIRO_PROFILE_MAX) return SHIRO_E_LIMIT;
    if (shiro_profile_validate(profile) != SHIRO_OK) return SHIRO_E_MALFORMED;
    assigned = store->next_id;
    while (assigned == 0 || shiro_store_find(store, assigned)) {
        ++assigned;
        if (assigned == 0) assigned = 1;
    }
    store->profiles[store->count] = *profile;
    store->profiles[store->count].id = assigned;
    store->count++;
    store->next_id = assigned + 1;
    if (store->next_id == 0) store->next_id = 1;
    if (id) *id = assigned;
    return SHIRO_OK;
}

shiro_status shiro_store_remove(shiro_store *store, uint32_t id) {
    size_t i;
    if (!store || !id) return SHIRO_E_ARG;
    for (i = 0; i < store->count; ++i) {
        if (store->profiles[i].id == id) {
            if (i + 1 < store->count) memmove(&store->profiles[i], &store->profiles[i + 1], (store->count - i - 1) * sizeof(store->profiles[0]));
            memset(&store->profiles[store->count - 1], 0, sizeof(store->profiles[0]));
            store->count--;
            if (store->selected == id) store->selected = 0;
            return SHIRO_OK;
        }
    }
    return SHIRO_E_NOTFOUND;
}

shiro_status shiro_store_select(shiro_store *store, uint32_t id) {
    if (!store) return SHIRO_E_ARG;
    if (!id) { store->selected = 0; return SHIRO_OK; }
    if (!shiro_store_find(store, id)) return SHIRO_E_NOTFOUND;
    store->selected = id;
    return SHIRO_OK;
}

void shiro_store_clear(shiro_store *store) {
    if (!store) return;
    shiro_wipe(store, sizeof(*store));
}

int shiro_store_profile_endpoint(const shiro_profile *profile, char *out, size_t cap) {
    uint16_t port = 0;
    if (!profile || !out || !cap) return 0;
    if (profile->endpoint_port_count) port = profile->endpoint_ports[0];
    if (!profile->endpoint_host[0]) return 0;
    if (strchr(profile->endpoint_host, ':')) {
        snprintf(out, cap, "[%s]:%u", profile->endpoint_host, (unsigned)port);
    } else {
        snprintf(out, cap, "%s:%u", profile->endpoint_host, (unsigned)port);
    }
    return 1;
}
