#ifndef SHIRO_STORE_H
#define SHIRO_STORE_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_profile.h"

/* the profile store is one bounded json document with a fixed version. it is
   read and written as a whole, and the file keeps its mode 0600. the daemon
   keeps the only copy in memory; the app only receives summaries */

#define SHIRO_STORE_FILE_MAX (512u * 1024u)

typedef struct shiro_store {
    shiro_profile profiles[SHIRO_PROFILE_MAX];
    size_t count;
    uint32_t selected;
    uint32_t next_id;
    int auto_connect;
    int auto_reconnect;
} shiro_store;

/* a missing file is a valid empty store. a malformed file is an error and
   leaves the caller's default store alone, so it is never silently replaced */
shiro_status shiro_store_load(shiro_store *store, const char *path, char *error, size_t error_cap);
shiro_status shiro_store_save(const shiro_store *store, const char *path, char *error, size_t error_cap);

const shiro_profile *shiro_store_find(const shiro_store *store, uint32_t id);
const shiro_profile *shiro_store_selected(const shiro_store *store);
shiro_status shiro_store_add(shiro_store *store, const shiro_profile *profile, uint32_t *id);
shiro_status shiro_store_remove(shiro_store *store, uint32_t id);
shiro_status shiro_store_select(shiro_store *store, uint32_t id);

/* erase keys and profile data before the daemon exits */
void shiro_store_clear(shiro_store *store);

/* "1.2.3.4", or "1.2.3.4:443" for a double stack profile, only the first port
   is shown. false when the profile has no endpoint */
int shiro_store_profile_endpoint(const shiro_profile *profile, char *out, size_t cap);

#endif
