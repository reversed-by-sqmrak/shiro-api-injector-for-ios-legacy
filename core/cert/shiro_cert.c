#include "shiro_cert.h"

#include <string.h>

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static void clear_errors(void) {
    ERR_clear_error();
}

shiro_status shiro_cert_ec_generate(uint8_t *private_der, size_t private_cap, size_t *private_len,
                                    uint8_t *public_der, size_t public_cap, size_t *public_len) {
    EVP_PKEY *key = NULL;
    unsigned char *private_bytes = NULL, *public_bytes = NULL;
    int private_size = 0, public_size = 0;
    shiro_status status = SHIRO_E_CRYPTO;
    if (private_len) *private_len = 0;
    if (public_len) *public_len = 0;
    if (!private_der || !public_der || !private_len || !public_len) return SHIRO_E_ARG;
    key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!key) goto done;
    private_size = i2d_PrivateKey(key, &private_bytes);
    public_size = i2d_PUBKEY(key, &public_bytes);
    if (private_size <= 0 || public_size <= 0) goto done;
    if ((size_t)private_size > private_cap) { status = SHIRO_E_LIMIT; goto done; }
    if ((size_t)public_size > public_cap) { status = SHIRO_E_LIMIT; goto done; }
    memcpy(private_der, private_bytes, (size_t)private_size);
    memcpy(public_der, public_bytes, (size_t)public_size);
    *private_len = (size_t)private_size;
    *public_len = (size_t)public_size;
    status = SHIRO_OK;
done:
    OPENSSL_free(private_bytes);
    OPENSSL_free(public_bytes);
    EVP_PKEY_free(key);
    clear_errors();
    return status;
}

shiro_status shiro_cert_ec_self_signed(const uint8_t *private_der, size_t private_len,
                                       uint8_t *cert_der, size_t cert_cap, size_t *cert_len) {
    const unsigned char *cursor = private_der;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    X509_NAME *name;
    unsigned char *bytes = NULL;
    int size = 0;
    shiro_status status = SHIRO_E_CRYPTO;
    if (cert_len) *cert_len = 0;
    if (!private_der || !cert_der || !cert_len || !private_len) return SHIRO_E_ARG;
    key = d2i_AutoPrivateKey(NULL, &cursor, (long)private_len);
    if (!key) goto done;
    cert = X509_new();
    if (!cert) goto done;
    if (X509_set_version(cert, 2) != 1) goto done;
    if (ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) != 1) goto done;
    if (!X509_gmtime_adj(X509_getm_notBefore(cert), -60)) goto done;
    if (!X509_gmtime_adj(X509_getm_notAfter(cert), 86400)) goto done;
    if (X509_set_pubkey(cert, key) != 1) goto done;
    name = X509_get_subject_name(cert);
    if (!name || X509_set_issuer_name(cert, name) != 1) goto done;
    if (X509_sign(cert, key, EVP_sha256()) <= 0) goto done;
    size = i2d_X509(cert, &bytes);
    if (size <= 0) goto done;
    if ((size_t)size > cert_cap) { status = SHIRO_E_LIMIT; goto done; }
    memcpy(cert_der, bytes, (size_t)size);
    *cert_len = (size_t)size;
    status = SHIRO_OK;
done:
    OPENSSL_free(bytes);
    X509_free(cert);
    EVP_PKEY_free(key);
    clear_errors();
    return status;
}

int shiro_cert_pin_matches(const void *certificate, const char *public_key_pem) {
    const X509 *cert = certificate;
    BIO *bio = NULL;
    EVP_PKEY *pinned = NULL, *peer = NULL;
    int matches = 0;
    if (!cert || !public_key_pem || !public_key_pem[0]) return 0;
    peer = X509_get0_pubkey(cert);
    bio = BIO_new_mem_buf(public_key_pem, -1);
    pinned = bio ? PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL) : NULL;
    if (pinned && peer && EVP_PKEY_eq(peer, pinned) == 1) matches = 1;
    EVP_PKEY_free(pinned);
    BIO_free(bio);
    clear_errors();
    return matches;
}

int shiro_cert_matches_host(const void *certificate, const char *host) {
    const X509 *cert = certificate;
    if (!cert || !host || !host[0]) return 0;
    return X509_check_host((X509 *)cert, host, strlen(host), 0, NULL) == 1;
}

int shiro_cert_is_current(const void *certificate) {
    const X509 *cert = certificate;
    if (!cert) return 0;
    return X509_cmp_current_time(X509_get0_notBefore(cert)) <= 0 &&
           X509_cmp_current_time(X509_get0_notAfter(cert)) >= 0;
}
