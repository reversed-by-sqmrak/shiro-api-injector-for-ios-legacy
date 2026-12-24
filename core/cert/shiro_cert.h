#ifndef SHIRO_CERT_H
#define SHIRO_CERT_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* the masque device authenticates with an ecdsa p-256 key whose public half
   is enrolled with the account. the same key signs the short-lived client
   certificate used for the tls handshake. the server certificate is not
   issued by a public ca: the exact public key registered for the device is
   the trust anchor, so it is compared directly */

shiro_status shiro_cert_ec_generate(uint8_t *private_der, size_t private_cap, size_t *private_len,
                                    uint8_t *public_der, size_t public_cap, size_t *public_len);

/* a self-signed certificate for the enrolled key. valid for one day, which is
   longer than a dial and leaves no long-lived client identity on disk */
shiro_status shiro_cert_ec_self_signed(const uint8_t *private_der, size_t private_len,
                                       uint8_t *cert_der, size_t cert_cap, size_t *cert_len);

/* 1 when the certificate carries the public key in pem and is valid now.
   0 for a different key, an unreadable certificate or a key outside its dates */
int shiro_cert_pin_matches(const void *certificate, const char *public_key_pem);

/* 1 when the certificate's subject alternative names or common name match */
int shiro_cert_matches_host(const void *certificate, const char *host);

/* 1 while the certificate is inside its validity interval */
int shiro_cert_is_current(const void *certificate);

#endif
