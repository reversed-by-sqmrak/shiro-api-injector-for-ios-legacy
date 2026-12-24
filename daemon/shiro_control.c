#include "shiro_control.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "shiro_bytes.h"
#include "shiro_ip.h"
#include "shiro_logger.h"
#include "shiro_nat64.h"
#include "shiro_paths.h"
#include "shiro_profile.h"
#include "shiro_register.h"
#include "shiro_session.h"
#include "shiro_warp_http.h"
#include "shiro_warp_profile.h"
#include "shiro_version.h"

static void set_error(char *error, size_t cap, const char *text) {
    if (error && cap) snprintf(error, cap, "%s", text ? text : "");
}

static size_t response_error(char *buffer, size_t cap, const char *message) {
    shiro_json_out writer;
    size_t length = 0;
    shiro_json_out_init(&writer, buffer, cap);
    shiro_json_out_object(&writer);
    shiro_json_out_key(&writer, "ok");
    shiro_json_out_bool(&writer, 0);
    shiro_json_out_key(&writer, "error");
    shiro_json_out_string(&writer, message ? message : "request failed");
    shiro_json_out_end(&writer);
    if (shiro_json_out_finish(&writer, &length) != SHIRO_OK) {
        if (cap > 2) { buffer[0] = '{'; buffer[1] = '}'; buffer[2] = '\0'; }
        return 2;
    }
    return length;
}

static int request_string(const shiro_json *root, const char *key, char *out, size_t cap, int required) {
    const shiro_json *node = shiro_json_get(root, key);
    const char *text;
    size_t len = 0;
    if (!node) return required ? -1 : 0;
    if (shiro_json_kind(node) != SHIRO_JSON_STRING) return -1;
    text = shiro_json_string(node, &len);
    if (!text || len >= cap) return -1;
    memcpy(out, text, len);
    out[len] = '\0';
    return 0;
}

static int request_u32(const shiro_json *root, const char *key, uint32_t *out, int required) {
    const shiro_json *node = shiro_json_get(root, key);
    int64_t value = 0;
    if (!node) return required ? -1 : 0;
    if (shiro_json_int(node, &value) != SHIRO_OK || value < 0 || value > UINT32_MAX) return -1;
    *out = (uint32_t)value;
    return 0;
}

static int request_bool(const shiro_json *root, const char *key, int *out, int *present) {
    const shiro_json *node = shiro_json_get(root, key);
    int value = 0;
    if (present) *present = 0;
    if (!node) return 0;
    if (shiro_json_bool(node, &value) != SHIRO_OK) return -1;
    *out = value;
    if (present) *present = 1;
    return 0;
}

static int has_amnezia(const shiro_profile *profile) {
    size_t i;
    if (profile->jc || profile->jmin || profile->jmax || profile->s1 || profile->s2 ||
        profile->h1 || profile->h2 || profile->h3 || profile->h4) return 1;
    for (i = 0; i < SHIRO_PROFILE_SIGNATURES; ++i) if (profile->signatures[i][0]) return 1;
    return 0;
}

static void write_string_array(shiro_json_out *out, const char *const *items, size_t count) {
    size_t i;
    shiro_json_out_array(out);
    for (i = 0; i < count; ++i) shiro_json_out_string(out, items[i]);
    shiro_json_out_end(out);
}

static void write_profile_summary(shiro_json_out *out, const shiro_profile *profile) {
    char endpoint[SHIRO_PROFILE_HOST_MAX + 16];
    size_t i;
    shiro_json_out_object(out);
    shiro_json_out_key(out, "id");
    shiro_json_out_int(out, profile->id);
    shiro_json_out_key(out, "name");
    shiro_json_out_string(out, profile->name);
    shiro_json_out_key(out, "type");
    if (profile->kind == SHIRO_PROFILE_MASQUE) shiro_json_out_string(out, "masque");
    else shiro_json_out_string(out, has_amnezia(profile) ? "amneziawg" : "wireguard");
    shiro_json_out_key(out, "warp");
    shiro_json_out_bool(out, profile->is_warp);
    if (shiro_store_profile_endpoint(profile, endpoint, sizeof(endpoint))) {
        shiro_json_out_key(out, "endpoint");
        shiro_json_out_string(out, endpoint);
    }
    shiro_json_out_key(out, "ports");
    shiro_json_out_array(out);
    for (i = 0; i < profile->endpoint_port_count; ++i) shiro_json_out_int(out, profile->endpoint_ports[i]);
    shiro_json_out_end(out);
    shiro_json_out_key(out, "ipv4");
    shiro_json_out_array(out);
    for (i = 0; i < profile->address4_count; ++i) {
        char text[32];
        if (shiro_ip_format(profile->address4[i], 4, text, sizeof(text)) == 0) shiro_json_out_string(out, text);
    }
    shiro_json_out_end(out);
    shiro_json_out_key(out, "ipv6");
    shiro_json_out_array(out);
    for (i = 0; i < profile->address6_count; ++i) {
        char text[64];
        if (shiro_ip_format(profile->address6[i], 16, text, sizeof(text)) == 0) shiro_json_out_string(out, text);
    }
    shiro_json_out_end(out);
    shiro_json_out_key(out, "dns");
    {
        const char *items[SHIRO_PROFILE_DNS_MAX];
        for (i = 0; i < profile->dns_count; ++i) items[i] = profile->dns[i];
        write_string_array(out, items, profile->dns_count);
    }
    shiro_json_out_key(out, "mtu");
    shiro_json_out_int(out, profile->mtu);
    shiro_json_out_key(out, "exit");
    shiro_json_out_string(out, profile->has_nat64 ? profile->nat64_label : "Direct");
    if (profile->has_nat64) {
        char prefix[64];
        if (shiro_nat64_format_prefix(profile->nat64_prefix, prefix, sizeof(prefix)) == 0) {
            shiro_json_out_key(out, "nat64");
            shiro_json_out_string(out, prefix);
        }
    }
    if (profile->kind == SHIRO_PROFILE_MASQUE) {
        shiro_json_out_key(out, "server_name");
        shiro_json_out_string(out, profile->server_name);
    }
    shiro_json_out_end(out);
}

static void write_exits(shiro_json_out *out) {
    const shiro_nat64_route *routes;
    size_t count = 0, i;
    routes = shiro_nat64_routes(&count);
    shiro_json_out_array(out);
    for (i = 0; i < count; ++i) {
        shiro_json_out_object(out);
        shiro_json_out_key(out, "label");
        shiro_json_out_string(out, routes[i].label);
        shiro_json_out_key(out, "prefix");
        shiro_json_out_string(out, routes[i].prefix);
        shiro_json_out_end(out);
    }
    shiro_json_out_end(out);
}

static void write_profiles(shiro_json_out *out, const shiro_store *store) {
    size_t i;
    shiro_json_out_array(out);
    for (i = 0; i < store->count; ++i) write_profile_summary(out, &store->profiles[i]);
    shiro_json_out_end(out);
}

static const char *state_name(shiro_session_state state) {
    switch (state) {
    case SHIRO_SESSION_OFF: return "off";
    case SHIRO_SESSION_CONNECTING: return "connecting";
    case SHIRO_SESSION_UP: return "up";
    case SHIRO_SESSION_FAILED: return "failed";
    }
    return "unknown";
}

static int apply_dns(shiro_profile *profile, const shiro_json *node) {
    const shiro_json *item;
    size_t count = 0;
    if (shiro_json_kind(node) != SHIRO_JSON_ARRAY) return -1;
    for (item = shiro_json_first(node); item; item = shiro_json_next(item)) {
        const char *text;
        size_t len = 0;
        uint8_t address[16];
        uint8_t address_len = 0;
        if (shiro_json_kind(item) != SHIRO_JSON_STRING || count >= SHIRO_PROFILE_DNS_MAX) return -1;
        text = shiro_json_string(item, &len);
        if (!text || len == 0 || len >= sizeof(profile->dns[0])) return -1;
        if (shiro_ip_parse(text, len, address, &address_len) != SHIRO_OK) return -1;
        memcpy(profile->dns[count], text, len + 1);
        ++count;
    }
    profile->dns_count = count;
    return 0;
}

static int apply_nat64(shiro_profile *profile, const char *text) {
    if (!text[0]) {
        profile->has_nat64 = 0;
        profile->nat64_prefix[0] = 0;
        profile->nat64_label[0] = 0;
        return 0;
    }
    if (shiro_nat64_parse_prefix(text, strlen(text), profile->nat64_prefix) != SHIRO_OK) return -1;
    profile->has_nat64 = 1;
    snprintf(profile->nat64_label, sizeof(profile->nat64_label), "%s", shiro_nat64_label_for(profile->nat64_prefix));
    return 0;
}

static int commit_store(shiro_daemon *daemon, shiro_store *candidate, char *error, size_t error_cap) {
    if (shiro_store_save(candidate, SHIRO_STORE_PATH, error, error_cap) != SHIRO_OK) return -1;
    daemon->store = *candidate;
    return 0;
}

int shiro_control_handle(shiro_daemon *daemon, const char *request, size_t request_len,
                         char *response, size_t response_cap, size_t *response_len) {
    shiro_json_doc *doc = NULL;
    const shiro_json *root;
    shiro_json_out writer;
    char command[64] = "";
    char error[512] = "";
    if (response_len) *response_len = 0;
    if (!daemon || !request || !response || !response_cap || !response_len) return -1;
    if (shiro_json_parse(request, request_len, &doc) != SHIRO_OK) {
        *response_len = response_error(response, response_cap, "the request is not valid json");
        return 0;
    }
    root = shiro_json_root(doc);
    if (!root || shiro_json_kind(root) != SHIRO_JSON_OBJECT ||
        request_string(root, "command", command, sizeof(command), 1) != 0) {
        *response_len = response_error(response, response_cap, "the request has no command");
        shiro_json_free(doc);
        return 0;
    }
    shiro_json_out_init(&writer, response, response_cap);
    shiro_json_out_object(&writer);
    shiro_json_out_key(&writer, "ok");
    shiro_json_out_bool(&writer, 1);

    if (strcmp(command, "status") == 0 || strcmp(command, "info") == 0) {
        shiro_session_status session;
        shiro_session_get_status(daemon->session, &session);
        shiro_json_out_key(&writer, "version");
        shiro_json_out_string(&writer, SHIRO_VERSION);
        shiro_json_out_key(&writer, "state");
        shiro_json_out_string(&writer, state_name(session.state));
        shiro_json_out_key(&writer, "enabled");
        shiro_json_out_bool(&writer, session.enabled);
        shiro_json_out_key(&writer, "profile_id");
        shiro_json_out_int(&writer, session.profile_id);
        shiro_json_out_key(&writer, "profile_name");
        shiro_json_out_string(&writer, session.profile_name);
        shiro_json_out_key(&writer, "last_error");
        shiro_json_out_string(&writer, session.last_error);
        shiro_json_out_key(&writer, "bytes_in");
        shiro_json_out_int(&writer, (int64_t)session.bytes_in);
        shiro_json_out_key(&writer, "bytes_out");
        shiro_json_out_int(&writer, (int64_t)session.bytes_out);
        shiro_json_out_key(&writer, "packets_in");
        shiro_json_out_int(&writer, (int64_t)session.packets_in);
        shiro_json_out_key(&writer, "packets_out");
        shiro_json_out_int(&writer, (int64_t)session.packets_out);
        shiro_json_out_key(&writer, "dropped");
        shiro_json_out_int(&writer, (int64_t)session.dropped);
        shiro_json_out_key(&writer, "handshakes");
        shiro_json_out_int(&writer, (int64_t)session.handshakes);
        shiro_json_out_key(&writer, "uptime_ms");
        shiro_json_out_int(&writer, (int64_t)session.uptime_ms);
        shiro_json_out_key(&writer, "pid");
        shiro_json_out_int(&writer, (int64_t)getpid());
        pthread_mutex_lock(&daemon->store_lock);
        shiro_json_out_key(&writer, "selected");
        shiro_json_out_int(&writer, daemon->store.selected);
        shiro_json_out_key(&writer, "auto_connect");
        shiro_json_out_bool(&writer, daemon->store.auto_connect);
        shiro_json_out_key(&writer, "auto_reconnect");
        shiro_json_out_bool(&writer, daemon->store.auto_reconnect);
        shiro_json_out_key(&writer, "profiles");
        write_profiles(&writer, &daemon->store);
        shiro_json_out_key(&writer, "exits");
        write_exits(&writer);
        pthread_mutex_unlock(&daemon->store_lock);
    } else if (strcmp(command, "profiles") == 0) {
        pthread_mutex_lock(&daemon->store_lock);
        shiro_json_out_key(&writer, "selected");
        shiro_json_out_int(&writer, daemon->store.selected);
        shiro_json_out_key(&writer, "profiles");
        write_profiles(&writer, &daemon->store);
        pthread_mutex_unlock(&daemon->store_lock);
    } else if (strcmp(command, "exits") == 0) {
        shiro_json_out_key(&writer, "exits");
        write_exits(&writer);
    } else if (strcmp(command, "connect") == 0 || strcmp(command, "retry") == 0) {
        if (shiro_daemon_connect_selected(daemon, error, sizeof(error)) != 0) goto fail;
    } else if (strcmp(command, "disconnect") == 0) {
        shiro_session_disconnect(daemon->session);
    } else if (strcmp(command, "select") == 0) {
        uint32_t id = 0;
        shiro_store *candidate;
        shiro_session_status session;
        shiro_session_get_status(daemon->session, &session);
        if (request_u32(root, "id", &id, 1) != 0 || id == 0) { set_error(error, sizeof(error), "missing profile id"); goto fail; }
        if (session.enabled) { set_error(error, sizeof(error), "disconnect before changing the selected profile"); goto fail; }
        candidate = malloc(sizeof(*candidate));
        if (!candidate) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        pthread_mutex_lock(&daemon->store_lock);
        *candidate = daemon->store;
        if (shiro_store_select(candidate, id) != SHIRO_OK) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            set_error(error, sizeof(error), "the profile does not exist");
            goto fail;
        }
        if (commit_store(daemon, candidate, error, sizeof(error)) != 0) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            goto fail;
        }
        shiro_wipe(candidate, sizeof(*candidate)); free(candidate);
        pthread_mutex_unlock(&daemon->store_lock);
        shiro_json_out_key(&writer, "selected");
        shiro_json_out_int(&writer, id);
    } else if (strcmp(command, "remove") == 0) {
        uint32_t id = 0;
        shiro_store *candidate;
        shiro_session_status session;
        shiro_session_get_status(daemon->session, &session);
        if (request_u32(root, "id", &id, 1) != 0 || id == 0) { set_error(error, sizeof(error), "missing profile id"); goto fail; }
        if (session.enabled) { set_error(error, sizeof(error), "disconnect before removing a profile"); goto fail; }
        candidate = malloc(sizeof(*candidate));
        if (!candidate) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        pthread_mutex_lock(&daemon->store_lock);
        *candidate = daemon->store;
        if (shiro_store_remove(candidate, id) != SHIRO_OK) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            set_error(error, sizeof(error), "the profile does not exist");
            goto fail;
        }
        if (commit_store(daemon, candidate, error, sizeof(error)) != 0) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            goto fail;
        }
        shiro_wipe(candidate, sizeof(*candidate)); free(candidate);
        pthread_mutex_unlock(&daemon->store_lock);
    } else if (strcmp(command, "settings") == 0) {
        int auto_connect = 0, auto_reconnect = 0, have_connect = 0, have_reconnect = 0;
        shiro_store *candidate;
        if (request_bool(root, "auto_connect", &auto_connect, &have_connect) != 0 ||
            request_bool(root, "auto_reconnect", &auto_reconnect, &have_reconnect) != 0) {
            set_error(error, sizeof(error), "the settings are not valid");
            goto fail;
        }
        candidate = malloc(sizeof(*candidate));
        if (!candidate) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        pthread_mutex_lock(&daemon->store_lock);
        *candidate = daemon->store;
        if (have_connect) candidate->auto_connect = auto_connect;
        if (have_reconnect) candidate->auto_reconnect = auto_reconnect;
        if (commit_store(daemon, candidate, error, sizeof(error)) != 0) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            goto fail;
        }
        auto_reconnect = candidate->auto_reconnect;
        shiro_wipe(candidate, sizeof(*candidate)); free(candidate);
        shiro_session_set_auto_reconnect(daemon->session, auto_reconnect);
        pthread_mutex_unlock(&daemon->store_lock);
        shiro_json_out_key(&writer, "auto_connect");
        shiro_json_out_bool(&writer, daemon->store.auto_connect);
        shiro_json_out_key(&writer, "auto_reconnect");
        shiro_json_out_bool(&writer, daemon->store.auto_reconnect);
    } else if (strcmp(command, "import") == 0) {
        char name[SHIRO_PROFILE_NAME_MAX] = "";
        char format[16] = "";
        char *text = NULL;
        const shiro_json *text_node = shiro_json_get(root, "text");
        const char *body;
        size_t body_len = 0;
        shiro_profile profile;
        shiro_store *candidate;
        uint32_t new_id = 0;
        if (!text_node || shiro_json_kind(text_node) != SHIRO_JSON_STRING) { set_error(error, sizeof(error), "missing configuration text"); goto fail; }
        body = shiro_json_string(text_node, &body_len);
        if (!body || body_len == 0 || body_len > SHIRO_PROFILE_CONF_MAX) { set_error(error, sizeof(error), "the configuration is empty or too large"); goto fail; }
        text = malloc(body_len + 1);
        if (!text) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        memcpy(text, body, body_len); text[body_len] = '\0';
        if (request_string(root, "name", name, sizeof(name), 0) != 0 || request_string(root, "format", format, sizeof(format), 0) != 0) {
            free(text); set_error(error, sizeof(error), "the import options are not valid"); goto fail;
        }
        {
            const char *start = text;
            while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') ++start;
            if ((unsigned char)start[0] == 0xef && (unsigned char)start[1] == 0xbb && (unsigned char)start[2] == 0xbf) start += 3;
            if (strcmp(format, "conf") != 0 && *start == '{') {
                if (shiro_profile_from_json(text, body_len, &profile) != SHIRO_OK) {
                    free(text); set_error(error, sizeof(error), "the json profile is not valid"); goto fail;
                }
                if (name[0] && shiro_profile_name_set(&profile, name) != SHIRO_OK) {
                    free(text); set_error(error, sizeof(error), "the profile name is not valid"); goto fail;
                }
            } else if (strcmp(format, "json") == 0) {
                if (shiro_profile_from_json(text, body_len, &profile) != SHIRO_OK) {
                    free(text); set_error(error, sizeof(error), "the json profile is not valid"); goto fail;
                }
                if (name[0] && shiro_profile_name_set(&profile, name) != SHIRO_OK) {
                    free(text); set_error(error, sizeof(error), "the profile name is not valid"); goto fail;
                }
            } else {
                shiro_status parse = shiro_profile_from_conf(text, body_len, name[0] ? name : NULL, &profile);
                if (parse != SHIRO_OK) {
                    free(text);
                    if (parse == SHIRO_E_UNSUPPORTED) set_error(error, sizeof(error), "the configuration uses a field this app does not support");
                    else if (parse == SHIRO_E_LIMIT) set_error(error, sizeof(error), "the configuration is too large or has too many entries");
                    else set_error(error, sizeof(error), "the configuration is not a valid wireguard or amneziawg profile");
                    goto fail;
                }
            }
        }
        free(text);
        profile.id = 0;
        candidate = malloc(sizeof(*candidate));
        if (!candidate) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        pthread_mutex_lock(&daemon->store_lock);
        *candidate = daemon->store;
        if (shiro_store_add(candidate, &profile, &new_id) != SHIRO_OK) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            set_error(error, sizeof(error), "the profile list is full or the profile is invalid");
            goto fail;
        }
        if (candidate->selected == 0) candidate->selected = new_id;
        if (commit_store(daemon, candidate, error, sizeof(error)) != 0) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            goto fail;
        }
        shiro_wipe(candidate, sizeof(*candidate)); free(candidate);
        pthread_mutex_unlock(&daemon->store_lock);
        shiro_json_out_key(&writer, "profile_id");
        shiro_json_out_int(&writer, new_id);
        shiro_log_line("profile %u imported: %s", new_id, profile.name);
        shiro_wipe(&profile, sizeof(profile));
    } else if (strcmp(command, "register") == 0) {
        char mode[32] = "", name[SHIRO_PROFILE_NAME_MAX] = "", nat64[64] = "";
        shiro_warp_mode warp_mode;
        shiro_warp_transport transport;
        shiro_account account;
        shiro_profile profile;
        shiro_store *candidate;
        uint32_t new_id = 0;
        shiro_session_status session;
        shiro_status status;
        if (request_string(root, "mode", mode, sizeof(mode), 1) != 0 ||
            request_string(root, "name", name, sizeof(name), 0) != 0 ||
            request_string(root, "nat64", nat64, sizeof(nat64), 0) != 0) {
            set_error(error, sizeof(error), "the registration options are not valid");
            goto fail;
        }
        if (strcmp(mode, "masque") == 0) warp_mode = SHIRO_WARP_MASQUE;
        else if (strcmp(mode, "wireguard") == 0) warp_mode = SHIRO_WARP_WIREGUARD;
        else { set_error(error, sizeof(error), "unknown warp mode"); goto fail; }
        if (name[0]) {
            shiro_profile check;
            memset(&check, 0, sizeof(check));
            if (shiro_profile_name_set(&check, name) != SHIRO_OK) { set_error(error, sizeof(error), "the profile name is not valid"); goto fail; }
        }
        if (nat64[0]) {
            uint8_t prefix[12];
            if (shiro_nat64_parse_prefix(nat64, strlen(nat64), prefix) != SHIRO_OK) { set_error(error, sizeof(error), "the nat64 prefix is not valid"); goto fail; }
        }
        shiro_session_get_status(daemon->session, &session);
        if (session.enabled) { set_error(error, sizeof(error), "disconnect before adding a warp account"); goto fail; }
        shiro_log_line("warp %s registration started", mode);
        memset(&transport, 0, sizeof(transport));
        transport.call = shiro_warp_http_call;
        status = shiro_warp_register(&transport, warp_mode, name[0] ? name : NULL, &account, error, sizeof(error));
        if (status != SHIRO_OK) {
            shiro_log_line("warp %s registration failed: %s", mode, error[0] ? error : "unknown error");
            goto fail;
        }
        status = shiro_profile_from_warp_account(&account, warp_mode, name[0] ? name : NULL, &profile);
        shiro_wipe(&account, sizeof(account));
        if (status != SHIRO_OK) { set_error(error, sizeof(error), "the warp account could not be turned into a profile"); goto fail; }
        if (nat64[0] && apply_nat64(&profile, nat64) != 0) {
            shiro_wipe(&profile, sizeof(profile));
            set_error(error, sizeof(error), "the nat64 prefix is not valid");
            goto fail;
        }
        profile.id = 0;
        candidate = malloc(sizeof(*candidate));
        if (!candidate) { shiro_wipe(&profile, sizeof(profile)); set_error(error, sizeof(error), "not enough memory"); goto fail; }
        pthread_mutex_lock(&daemon->store_lock);
        *candidate = daemon->store;
        if (shiro_store_add(candidate, &profile, &new_id) != SHIRO_OK) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            shiro_wipe(&profile, sizeof(profile));
            set_error(error, sizeof(error), "the profile list is full or the account is invalid");
            goto fail;
        }
        if (candidate->selected == 0) candidate->selected = new_id;
        if (commit_store(daemon, candidate, error, sizeof(error)) != 0) {
            shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            shiro_wipe(&profile, sizeof(profile));
            goto fail;
        }
        shiro_wipe(candidate, sizeof(*candidate)); free(candidate);
        pthread_mutex_unlock(&daemon->store_lock);
        shiro_log_line("profile %u registered: %s", new_id, profile.name);
        shiro_json_out_key(&writer, "profile_id");
        shiro_json_out_int(&writer, new_id);
        shiro_wipe(&profile, sizeof(profile));
    } else if (strcmp(command, "update") == 0) {
        uint32_t id = 0;
        char name[SHIRO_PROFILE_NAME_MAX] = "", nat64[64] = "";
        const shiro_json *node;
        int64_t mtu = 0;
        shiro_store *candidate;
        shiro_profile updated;
        shiro_session_status session;
        if (request_u32(root, "id", &id, 1) != 0 || id == 0) { set_error(error, sizeof(error), "missing profile id"); goto fail; }
        shiro_session_get_status(daemon->session, &session);
        if (session.enabled) { set_error(error, sizeof(error), "disconnect before editing a profile"); goto fail; }
        if (request_string(root, "name", name, sizeof(name), 0) != 0 ||
            request_string(root, "nat64", nat64, sizeof(nat64), 0) != 0) {
            set_error(error, sizeof(error), "the profile options are not valid");
            goto fail;
        }
        candidate = malloc(sizeof(*candidate));
        if (!candidate) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        pthread_mutex_lock(&daemon->store_lock);
        *candidate = daemon->store;
        {
            const shiro_profile *found = shiro_store_find(candidate, id);
            if (!found) { shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock); set_error(error, sizeof(error), "the profile does not exist"); goto fail; }
            updated = *found;
        }
        if (name[0] && shiro_profile_name_set(&updated, name) != SHIRO_OK) { shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock); set_error(error, sizeof(error), "the profile name is not valid"); goto fail; }
        node = shiro_json_get(root, "mtu");
        if (node) {
            if (shiro_json_int(node, &mtu) != SHIRO_OK || mtu < 576 || mtu > 1500) { shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock); set_error(error, sizeof(error), "the mtu is not valid"); goto fail; }
            updated.mtu = (uint16_t)mtu;
        }
        node = shiro_json_get(root, "dns");
        if (node && apply_dns(&updated, node) != 0) { shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock); set_error(error, sizeof(error), "the dns list is not valid"); goto fail; }
        if (nat64[0] || shiro_json_get(root, "nat64")) {
            if (apply_nat64(&updated, nat64) != 0) { shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock); set_error(error, sizeof(error), "the nat64 prefix is not valid"); goto fail; }
        }
        if (shiro_profile_validate(&updated) != SHIRO_OK) { shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock); set_error(error, sizeof(error), "the profile is no longer valid"); goto fail; }
        {
            size_t i;
            for (i = 0; i < candidate->count; ++i) if (candidate->profiles[i].id == id) { candidate->profiles[i] = updated; break; }
        }
        if (commit_store(daemon, candidate, error, sizeof(error)) != 0) {
            shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate); pthread_mutex_unlock(&daemon->store_lock);
            goto fail;
        }
        shiro_wipe(&updated, sizeof(updated)); shiro_wipe(candidate, sizeof(*candidate)); free(candidate);
        pthread_mutex_unlock(&daemon->store_lock);
        shiro_json_out_key(&writer, "profile_id");
        shiro_json_out_int(&writer, id);
    } else if (strcmp(command, "logs") == 0) {
        char *logs = malloc(64u * 1024u);
        if (!logs) { set_error(error, sizeof(error), "not enough memory"); goto fail; }
        if (shiro_log_tail(logs, 64u * 1024u) < 0) { free(logs); set_error(error, sizeof(error), "the log could not be read"); goto fail; }
        shiro_json_out_key(&writer, "logs");
        shiro_json_out_string(&writer, logs);
        free(logs);
    } else if (strcmp(command, "clearLogs") == 0) {
        if (shiro_log_clear() != 0) { set_error(error, sizeof(error), "the log could not be cleared"); goto fail; }
    } else if (strcmp(command, "ping") == 0) {
        shiro_json_out_key(&writer, "pong");
        shiro_json_out_bool(&writer, 1);
    } else {
        set_error(error, sizeof(error), "unknown command");
        goto fail;
    }
    shiro_json_out_end(&writer);
    if (shiro_json_out_finish(&writer, response_len) != SHIRO_OK) {
        *response_len = response_error(response, response_cap, "the response is too large");
    }
    shiro_json_free(doc);
    return 0;
fail:
    *response_len = response_error(response, response_cap, error[0] ? error : "request failed");
    shiro_json_free(doc);
    return 0;
}
