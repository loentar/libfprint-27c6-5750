#include "goodix_tls.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <stdlib.h>
#include <string.h>

struct GoodixTlsServer {
    SSL_CTX *ctx;
    SSL     *ssl;
    BIO     *rbio;
    BIO     *wbio;
    uint8_t  psk[64];
    size_t   psk_len;
    bool     established;
};

static int g_tls_ex_idx = -1;

bool goodix_psk_hash(const uint8_t *psk, size_t psk_len, uint8_t out_hash[32]) {
    if (!psk || !out_hash || psk_len == 0)
        return false;
    SHA256(psk, psk_len, out_hash);
    return true;
}

bool goodix_derive_pmk(const uint8_t *psk, size_t psk_len, uint8_t out_pmk[32]) {
    if (!psk || !out_pmk || psk_len == 0 || psk_len > 256)
        return false;
    uint8_t buf[520];
    size_t chunk = 2 + psk_len;
    buf[0] = (uint8_t)((psk_len >> 8) & 0xFF);
    buf[1] = (uint8_t)(psk_len & 0xFF);
    memcpy(buf + 2, psk, psk_len);
    memcpy(buf + chunk, buf, chunk);
    SHA256(buf, chunk * 2, out_pmk);
    return true;
}

static unsigned int psk_server_cb(SSL *ssl, const char *identity,
                                  unsigned char *psk, unsigned int max_psk_len) {
    (void)identity;
    GoodixTlsServer *srv = (GoodixTlsServer *)SSL_get_ex_data(ssl, g_tls_ex_idx);
    if (!srv || srv->psk_len > max_psk_len)
        return 0;
    memcpy(psk, srv->psk, srv->psk_len);
    return (unsigned int)srv->psk_len;
}

GoodixTlsServer *goodix_tls_server_new(const uint8_t *psk, size_t psk_len) {
    if (!psk || psk_len == 0 || psk_len > sizeof(((GoodixTlsServer *)0)->psk))
        return NULL;

    if (g_tls_ex_idx < 0) {
        g_tls_ex_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    }

    GoodixTlsServer *srv = (GoodixTlsServer *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    memcpy(srv->psk, psk, psk_len);
    srv->psk_len = psk_len;

    srv->ctx = SSL_CTX_new(TLS_server_method());
    if (!srv->ctx) {
        free(srv);
        return NULL;
    }

    SSL_CTX_set_min_proto_version(srv->ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(srv->ctx, TLS1_2_VERSION);
    /* Match OpenSSL 3.x SECLEVEL=0 + PSK cipher list (cipher-list.patch) */
    SSL_CTX_set_security_level(srv->ctx, 0);
    if (SSL_CTX_set_cipher_list(srv->ctx, "PSK-AES128-CBC-SHA256:ALL:@SECLEVEL=0") != 1) {
        SSL_CTX_set_cipher_list(srv->ctx, "ALL:@SECLEVEL=0");
    }
    SSL_CTX_set_psk_server_callback(srv->ctx, psk_server_cb);

    srv->ssl = SSL_new(srv->ctx);
    if (!srv->ssl) {
        SSL_CTX_free(srv->ctx);
        free(srv);
        return NULL;
    }
    SSL_set_ex_data(srv->ssl, g_tls_ex_idx, srv);

    srv->rbio = BIO_new(BIO_s_mem());
    srv->wbio = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(srv->rbio, -1);
    BIO_set_mem_eof_return(srv->wbio, -1);
    SSL_set_bio(srv->ssl, srv->rbio, srv->wbio);
    SSL_set_accept_state(srv->ssl);
    return srv;
}

void goodix_tls_server_free(GoodixTlsServer *srv) {
    if (!srv) return;
    if (srv->ssl) SSL_free(srv->ssl);
    if (srv->ctx) SSL_CTX_free(srv->ctx);
    memset(srv->psk, 0, sizeof(srv->psk));
    free(srv);
}

bool goodix_tls_feed_input(GoodixTlsServer *srv, const uint8_t *data, size_t len) {
    if (!srv || !data || len == 0)
        return false;
    int w = BIO_write(srv->rbio, data, (int)len);
    return w == (int)len;
}

size_t goodix_tls_drain_output(GoodixTlsServer *srv, uint8_t *out, size_t cap) {
    if (!srv || !out || cap == 0)
        return 0;
    int pending = BIO_ctrl_pending(srv->wbio);
    if (pending <= 0)
        return 0;
    size_t to_read = ((size_t)pending > cap) ? cap : (size_t)pending;
    int r = BIO_read(srv->wbio, out, (int)to_read);
    return (r > 0) ? (size_t)r : 0;
}

int goodix_tls_step_handshake(GoodixTlsServer *srv) {
    if (!srv) return -1;
    if (srv->established) return 1;

    int rc = SSL_do_handshake(srv->ssl);
    if (rc == 1) {
        srv->established = true;
        return 1;
    }
    int err = SSL_get_error(srv->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    return -1;
}

bool goodix_tls_is_established(const GoodixTlsServer *srv) {
    return srv && srv->established;
}

int goodix_tls_read_app(GoodixTlsServer *srv, uint8_t *out, size_t cap) {
    if (!srv || !srv->established || !out || cap == 0)
        return -1;
    int r = SSL_read(srv->ssl, out, (int)cap);
    if (r > 0) return r;
    int err = SSL_get_error(srv->ssl, r);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    return -1;
}

int goodix_tls_write_app(GoodixTlsServer *srv, const uint8_t *data, size_t len) {
    if (!srv || !srv->established || !data || len == 0)
        return -1;
    int w = SSL_write(srv->ssl, data, (int)len);
    if (w > 0) return w;
    int err = SSL_get_error(srv->ssl, w);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    return -1;
}
