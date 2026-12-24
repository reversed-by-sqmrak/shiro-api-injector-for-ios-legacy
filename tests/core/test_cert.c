#include <string.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "test_util.h"
#include "shiro_cert.h"

static char *public_pem(const unsigned char *der, size_t length) {
    const unsigned char *cursor = der;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &cursor, (long)length);
    BIO *bio = BIO_new(BIO_s_mem());
    BUF_MEM *memory = NULL;
    char *text = NULL;
    if (key && bio && PEM_write_bio_PUBKEY(bio, key) == 1) {
        BIO_get_mem_ptr(bio, &memory);
        if (memory && memory->length) {
            text = malloc(memory->length + 1);
            if (text) { memcpy(text, memory->data, memory->length); text[memory->length] = '\0'; }
        }
    }
    BIO_free(bio);
    EVP_PKEY_free(key);
    return text;
}

int main(void) {
    uint8_t private_der[512], public_der[512], cert_der[2048];
    size_t private_len = 0, public_len = 0, cert_len = 0;
    uint8_t other_private[512], other_public[512];
    size_t other_private_len = 0, other_public_len = 0;
    char *pem = NULL, *other_pem = NULL;
    const unsigned char *cursor;
    X509 *cert = NULL;
    CHECK_INT(shiro_cert_ec_generate(private_der, sizeof(private_der), &private_len,
                                     public_der, sizeof(public_der), &public_len), SHIRO_OK);
    CHECK(private_len > 0 && public_len > 0);
    CHECK_INT(shiro_cert_ec_self_signed(private_der, private_len, cert_der, sizeof(cert_der), &cert_len), SHIRO_OK);
    CHECK(cert_len > 0);
    cursor = cert_der;
    cert = d2i_X509(NULL, &cursor, (long)cert_len);
    CHECK(cert != NULL);
    CHECK_INT(shiro_cert_is_current(cert), 1);
    pem = public_pem(public_der, public_len);
    CHECK(pem != NULL);
    CHECK_INT(shiro_cert_pin_matches(cert, pem), 1);
    CHECK_INT(shiro_cert_matches_host(cert, "consumer-masque.cloudflareclient.com"), 0);
    CHECK_INT(shiro_cert_pin_matches(cert, "not a pem"), 0);
    CHECK_INT(shiro_cert_ec_generate(other_private, sizeof(other_private), &other_private_len,
                                     other_public, sizeof(other_public), &other_public_len), SHIRO_OK);
    other_pem = public_pem(other_public, other_public_len);
    CHECK(other_pem != NULL);
    CHECK_INT(shiro_cert_pin_matches(cert, other_pem), 0);
    free(pem);
    free(other_pem);
    X509_free(cert);
    puts("cert ok");
    return 0;
}
