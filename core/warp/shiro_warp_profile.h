#ifndef SHIRO_WARP_PROFILE_H
#define SHIRO_WARP_PROFILE_H

#include "shiro_profile.h"
#include "shiro_register.h"

/* the masque data plane is the http/2 fallback endpoint cloudflare serves to
   its own client. the key enrolled in the account is what identifies the tls
   server, not a public ca */
#define SHIRO_WARP_MASQUE_IP "162.159.198.2"
#define SHIRO_WARP_MASQUE_SERVER_NAME "consumer-masque.cloudflareclient.com"
#define SHIRO_WARP_MASQUE_AUTHORITY "cloudflareaccess.com"
#define SHIRO_WARP_MASQUE_PATH "/"
#define SHIRO_WARP_DNS "1.1.1.1"

shiro_status shiro_profile_from_warp_account(const shiro_account *account, shiro_warp_mode mode,
                                             const char *name, shiro_profile *out);

#endif
