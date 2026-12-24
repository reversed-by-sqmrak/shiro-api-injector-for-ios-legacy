#include "shiro_dns.h"

#include <stdio.h>
#include <string.h>

#include "legacy_ios.h"
#include "shiro_bytes.h"

void shiro_dns_init(shiro_dns *dns) {
    if (dns) dns->store = NULL;
}

#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>

/* the system configuration headers hide these calls as unavailable on ios,
   although every supported release exports them */
typedef const struct __SCDynamicStore *SCDynamicStoreRef;
extern SCDynamicStoreRef SCDynamicStoreCreate(CFAllocatorRef allocator, CFStringRef name, void *callout, void *context);
extern Boolean SCDynamicStoreAddTemporaryValue(SCDynamicStoreRef store, CFStringRef key, CFPropertyListRef value);
extern Boolean SCDynamicStoreRemoveValue(SCDynamicStoreRef store, CFStringRef key);
extern int SCError(void);
extern const char *SCErrorString(int status);

#define SHIRO_DNS_SERVICE "State:/Network/Service/com.shiro.injector/"

static CFStringRef dns_text(const char *text) {
    return CFStringCreateWithCString(kCFAllocatorDefault, text, kCFStringEncodingUTF8);
}

static CFArrayRef dns_array(const char *const *items, size_t count) {
    CFMutableArrayRef array = CFArrayCreateMutable(kCFAllocatorDefault, (CFIndex)count, &kCFTypeArrayCallBacks);
    size_t i;
    if (!array) return NULL;
    for (i = 0; i < count; ++i) {
        CFStringRef item = dns_text(items[i]);
        if (!item) { CFRelease(array); return NULL; }
        CFArrayAppendValue(array, item);
        CFRelease(item);
    }
    return array;
}

static CFArrayRef dns_one(const char *text) {
    return dns_array(&text, 1);
}

static void dns_put(CFMutableDictionaryRef dict, const char *key, CFTypeRef value) {
    CFStringRef name = dns_text(key);
    if (name && value) CFDictionarySetValue(dict, name, value);
    if (name) CFRelease(name);
    if (value) CFRelease(value);
}

static void dns_remove_keys(SCDynamicStoreRef store) {
    CFStringRef ipv4 = dns_text(SHIRO_DNS_SERVICE "IPv4");
    CFStringRef resolver = dns_text(SHIRO_DNS_SERVICE "DNS");
    if (resolver) { (void)SCDynamicStoreRemoveValue(store, resolver); CFRelease(resolver); }
    if (ipv4) { (void)SCDynamicStoreRemoveValue(store, ipv4); CFRelease(ipv4); }
}

static int dns_add(SCDynamicStoreRef store, const char *key, CFDictionaryRef value, char *reason, size_t cap) {
    CFStringRef name = dns_text(key);
    Boolean added = name && value && SCDynamicStoreAddTemporaryValue(store, name, value);
    if (name) CFRelease(name);
    if (added) return 0;
    {
        int status = SCError();
        if (reason && cap) snprintf(reason, cap, "configd refused %s: %s (SCError %d)", key, SCErrorString(status), status);
    }
    return -1;
}

shiro_status shiro_dns_publish(shiro_dns *dns, const char *ifname, const char *local4, const char *peer4,
                               const char *const *servers, size_t count, char *reason, size_t reason_cap) {
    CFStringRef name = NULL;
    SCDynamicStoreRef store = NULL;
    CFMutableDictionaryRef resolver = NULL, ipv4 = NULL;
    int primary_service;
    int result = -1;
    if (reason && reason_cap) reason[0] = '\0';
    if (!dns || !ifname || !ifname[0] || !servers || count == 0) return SHIRO_E_ARG;
    if (count > 8u) return SHIRO_E_LIMIT;
    shiro_dns_withdraw(dns);
    name = dns_text("shiroinjectord");
    store = name ? SCDynamicStoreCreate(kCFAllocatorDefault, name, NULL, NULL) : NULL;
    if (name) CFRelease(name);
    if (!store) {
        int status = SCError();
        if (reason && reason_cap) snprintf(reason, reason_cap, "cannot open the configd store: %s (SCError %d)", SCErrorString(status), status);
        return SHIRO_E_IO;
    }
    dns_remove_keys(store);
    primary_service = shiro_ios_major() < 10 && local4 && local4[0] && peer4 && peer4[0];
    if (primary_service) {
        int one = 1;
        ipv4 = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        if (ipv4) {
            dns_put(ipv4, "Addresses", dns_one(local4));
            dns_put(ipv4, "DestAddresses", dns_one(peer4));
            dns_put(ipv4, "InterfaceName", dns_text(ifname));
            dns_put(ipv4, "Router", dns_text(peer4));
            dns_put(ipv4, "OverridePrimary", CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &one));
        }
    }
    resolver = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (resolver) {
        dns_put(resolver, "ServerAddresses", dns_array(servers, count));
        dns_put(resolver, "InterfaceName", dns_text(ifname));
        if (!primary_service) dns_put(resolver, "SupplementalMatchDomains", dns_one(""));
    }
    if (!resolver || (primary_service && !ipv4)) {
        if (reason && reason_cap) snprintf(reason, reason_cap, "not enough memory for the resolver entry");
    } else if (dns_add(store, SHIRO_DNS_SERVICE "DNS", resolver, reason, reason_cap) == 0 &&
               (!primary_service || dns_add(store, SHIRO_DNS_SERVICE "IPv4", ipv4, reason, reason_cap) == 0)) {
        result = 0;
    }
    if (ipv4) CFRelease(ipv4);
    if (resolver) CFRelease(resolver);
    if (result != 0) {
        dns_remove_keys(store);
        CFRelease(store);
        return SHIRO_E_IO;
    }
    dns->store = (void *)store;
    return SHIRO_OK;
}

void shiro_dns_withdraw(shiro_dns *dns) {
    SCDynamicStoreRef store;
    if (!dns || !dns->store) return;
    store = (SCDynamicStoreRef)dns->store;
    dns_remove_keys(store);
    CFRelease(store);
    dns->store = NULL;
}

#else

shiro_status shiro_dns_publish(shiro_dns *dns, const char *ifname, const char *local4, const char *peer4,
                               const char *const *servers, size_t count, char *reason, size_t reason_cap) {
    (void)dns; (void)ifname; (void)local4; (void)peer4; (void)servers; (void)count;
    if (reason && reason_cap) snprintf(reason, reason_cap, "configd is unavailable on this host build");
    return SHIRO_E_UNSUPPORTED;
}

void shiro_dns_withdraw(shiro_dns *dns) {
    if (dns) dns->store = NULL;
}

#endif
