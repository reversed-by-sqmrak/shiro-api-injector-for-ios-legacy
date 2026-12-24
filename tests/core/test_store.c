#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test_util.h"
#include "shiro_store.h"

static const char *conf =
"[Interface]\n"
"PrivateKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\n"
"Address = 172.16.0.2/32, 2606:4700:110:8a36::2/128\n"
"DNS = 1.1.1.1\n"
"MTU = 1280\n"
"[Peer]\n"
"PublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=\n"
"Endpoint = 162.159.192.1:2408\n";

int main(void) {
    char path[] = "/tmp/shiro-store-XXXXXX";
    char error[256] = "";
    int fd = mkstemp(path);
    shiro_profile profile;
    shiro_store store, loaded;
    uint32_t id = 0;
    struct stat info;
    CHECK(fd >= 0);
    close(fd);
    unlink(path);
    CHECK_INT(shiro_store_load(&store, path, error, sizeof(error)), SHIRO_OK);
    CHECK_INT(store.count, 0);
    CHECK_INT(store.selected, 0);
    CHECK_INT(store.auto_connect, 1);
    CHECK_INT(store.auto_reconnect, 1);
    CHECK_INT(shiro_profile_from_conf(conf, strlen(conf), "fixture", &profile), SHIRO_OK);
    CHECK_INT(shiro_store_add(&store, &profile, &id), SHIRO_OK);
    CHECK_INT(id, 1);
    CHECK_INT(store.count, 1);
    CHECK_INT(store.selected, 0);
    CHECK_INT(shiro_store_select(&store, id), SHIRO_OK);
    CHECK_INT(store.selected, id);
    CHECK_INT(shiro_store_save(&store, path, error, sizeof(error)), SHIRO_OK);
    CHECK(stat(path, &info) == 0);
    CHECK_INT(info.st_mode & 0777, 0600);
    CHECK_INT(shiro_store_load(&loaded, path, error, sizeof(error)), SHIRO_OK);
    CHECK_INT(loaded.count, 1);
    CHECK_INT(loaded.selected, id);
    CHECK_INT(loaded.profiles[0].id, id);
    CHECK_STR(loaded.profiles[0].name, "fixture");
    {
        char endpoint[300];
        CHECK(shiro_store_profile_endpoint(&loaded.profiles[0], endpoint, sizeof(endpoint)));
        CHECK_STR(endpoint, "162.159.192.1:2408");
    }
    CHECK_INT(shiro_store_remove(&loaded, id), SHIRO_OK);
    CHECK_INT(loaded.count, 0);
    CHECK_INT(loaded.selected, 0);
    CHECK_INT(shiro_store_remove(&loaded, id), SHIRO_E_NOTFOUND);
    CHECK_INT(shiro_store_save(&loaded, path, error, sizeof(error)), SHIRO_OK);
    CHECK_INT(shiro_store_load(&loaded, path, error, sizeof(error)), SHIRO_OK);
    CHECK_INT(loaded.count, 0);
    unlink(path);
    CHECK_INT(shiro_store_load(&loaded, path, error, sizeof(error)), SHIRO_OK);
    CHECK_INT(loaded.count, 0);
    {
        FILE *file = fopen(path, "w");
        CHECK(file != NULL);
        fputs("not a store", file);
        fclose(file);
    }
    CHECK_INT(shiro_store_load(&loaded, path, error, sizeof(error)), SHIRO_E_MALFORMED);
    unlink(path);
    puts("store ok");
    return 0;
}
