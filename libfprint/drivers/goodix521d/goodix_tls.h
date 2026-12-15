#pragma once

#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Compute PSK slot verification hash = SHA256(psk) (Wbdi.dll PresetPskIsVaildG) */
bool goodix_psk_hash(const uint8_t *psk, size_t psk_len, uint8_t out_hash[32]);

/* Derive Goodix PMK = SHA256( (uint16_be(psk_len) || psk) * 2 )
 * (Wbdi.dll pskunify.c::CalculatePmk @ 0x03aa24, used for firmware HMAC) */
bool goodix_derive_pmk(const uint8_t *psk, size_t psk_len, uint8_t out_pmk[32]);

/* OpenSSL-backed TLS 1.2 PSK Server over memory BIOs (replaces Wbdi.dll mbedTLS SecTLS.c) */
typedef struct GoodixTlsServer GoodixTlsServer;

GoodixTlsServer *goodix_tls_server_new(const uint8_t *psk, size_t psk_len);
void goodix_tls_server_free(GoodixTlsServer *srv);

/* Feed raw TLS record bytes received from the sensor (flags 0xB0 / 0xB2) */
bool goodix_tls_feed_input(GoodixTlsServer *srv, const uint8_t *data, size_t len);

/* Drain raw TLS record bytes produced by OpenSSL to send to the sensor */
size_t goodix_tls_drain_output(GoodixTlsServer *srv, uint8_t *out, size_t cap);

/* Drive TLS handshake. Returns 1 when complete, 0 when more I/O needed, -1 on error */
int goodix_tls_step_handshake(GoodixTlsServer *srv);

bool goodix_tls_is_established(const GoodixTlsServer *srv);

/* Read decrypted application data from the TLS session */
int goodix_tls_read_app(GoodixTlsServer *srv, uint8_t *out, size_t cap);

/* Write plaintext application data into the TLS session (then drain_output) */
int goodix_tls_write_app(GoodixTlsServer *srv, const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif
