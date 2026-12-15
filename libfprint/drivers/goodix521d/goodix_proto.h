#pragma once

#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Geneva GM168SEC pack flags (Wbdi.dll geneva.c::_RecvPackage) */
#define GOODIX_FLAGS_TRANSPORT_MASK 0xF0
#define GOODIX_FLAGS_MSG_PROTOCOL   0xA0
#define GOODIX_FLAGS_TLS_HANDSHAKE  0xB0
#define GOODIX_FLAGS_TLS_APP_DATA   0xB2

/* Geneva MCU protocol command opcodes (Wbdi.dll fpmcucmd.c / geneva.c) */
#define GOODIX_CMD_NOP              0x00
#define GOODIX_CMD_MCU_GET_IMAGE    0x20
#define GOODIX_CMD_MCU_SWITCH_FDT_DOWN   0x32
#define GOODIX_CMD_MCU_SWITCH_FDT_UP     0x34
#define GOODIX_CMD_MCU_SWITCH_FDT_MODE   0x36
#define GOODIX_CMD_NAV              0x50
#define GOODIX_CMD_MCU_SLEEP        0x60
#define GOODIX_CMD_MCU_IDLE         0x70
#define GOODIX_CMD_WRITE_SENSOR_REG 0x80
#define GOODIX_CMD_READ_SENSOR_REG  0x82
#define GOODIX_CMD_UPLOAD_CONFIG    0x90
#define GOODIX_CMD_ENABLE_CHIP      0x96
#define GOODIX_CMD_RESET            0xA2
#define GOODIX_CMD_MCU_ERASE_APP    0xA4
#define GOODIX_CMD_READ_OTP         0xA6
#define GOODIX_CMD_FIRMWARE_VERSION 0xA8
#define GOODIX_CMD_SET_POV_CONFIG   0xAC
#define GOODIX_CMD_QUERY_MCU_STATE  0xAE
#define GOODIX_CMD_ACK              0xB0
#define GOODIX_CMD_SET_DRV_STATE    0xC4
#define GOODIX_CMD_REQUEST_TLS      0xD0
#define GOODIX_CMD_MCU_GET_POV_IMAGE 0xD2
#define GOODIX_CMD_TLS_ESTABLISHED  0xD4
#define GOODIX_CMD_PRESET_PSK_WRITE 0xE0
#define GOODIX_CMD_PRESET_PSK_READ  0xE4
#define GOODIX_CMD_WRITE_FIRMWARE   0xF0
#define GOODIX_CMD_CHECK_FIRMWARE   0xF4
#define GOODIX_CMD_GET_IAP_VERSION  0xF6

/* PSK TLV slot flags (Wbdi.dll pskunify.c / geneva.c) */
#define GOODIX_PSK_READ_FLAGS       0xBB020001u
#define GOODIX_PSK_WRITE_FLAGS      0xBB010003u

/* Known GFUSB_GM168SEC_APP firmware versions and default PSK/PMK hashes */
#define GOODIX_FW_GM168_10019       "GFUSB_GM168SEC_APP_10019"
#define GOODIX_FW_GM168_10034       "GFUSB_GM168SEC_APP_10034"

extern const uint8_t goodix_psk_zero[32];
extern const uint8_t goodix_psk_10034[32];
extern const uint8_t goodix_pmk_hash_10019[32];
extern const uint8_t goodix_pmk_hash_10034[32];

/* _HvMcuGetImage request (Wbdi.dll @ 0x0535c4) */
typedef struct {
    bool     tx_enable;         /* true -> flags base 0x01, false -> 0x81 */
    bool     use_dac;           /* sets bit 6 (0x40) */
    bool     hv_mode;           /* sets bit 2 (0x04) */
    uint8_t  mode_byte;         /* payload[1], typically 0x00 or 0x40 */
    uint8_t  dac_count;         /* 0..4 (4 for GF5298) */
    uint16_t dac[4];            /* little-endian DAC channel values */
} GoodixGetImageReq;

/* Pack & Protocol encoding/decoding (Wbdi.dll geneva.c) */
size_t goodix521d_encode_protocol(uint8_t cmd, const uint8_t *payload,
                              size_t payload_len, bool use_checksum,
                              uint8_t *out, size_t out_cap);

size_t goodix521d_encode_pack(uint8_t flags, const uint8_t *payload,
                          size_t payload_len, uint8_t *out, size_t out_cap);

bool goodix521d_decode_pack(const uint8_t *data, size_t len,
                        uint8_t *out_flags, const uint8_t **out_body,
                        size_t *out_body_len);

bool goodix521d_decode_protocol(const uint8_t *body, size_t body_len,
                            uint8_t *out_cmd, const uint8_t **out_payload,
                            size_t *out_payload_len);

/* Build _HvMcuGetImage payload (2 + 2*dac_count bytes) */
size_t goodix_build_get_image_payload(const GoodixGetImageReq *req,
                                      uint8_t *out, size_t out_cap);

/* Build exact GF5298 10019/10034 10-byte GET_IMAGE payload with OTP DAC + dynamic offset */
void goodix_build_521d_image_payload(const GoodixOtpInfo *otp,
                                     bool is_10034,
                                     int dac_delta,
                                     uint8_t out[10]);

/* Build exact GF5298 40-byte FDT_DOWN payload (wait_irq=false to arm, true to wait) */
void goodix_build_521d_fdt_down_payload(const GoodixOtpInfo *otp,
                                        bool wait_irq,
                                        uint8_t out[40]);

/* Exact GF5298 27-byte FDT_MODE payload */
extern const uint8_t goodix_521d_fdt_mode_payload[27];

/* Build FDT down/up/manual payload (op, use_base, fdt_base[24]) */
size_t goodix_build_fdt_payload(uint8_t op, bool has_base,
                                const uint8_t *fdt_base, size_t base_len,
                                uint8_t *out, size_t out_cap);

/* Build preset PSK read payload (16 bytes) */
size_t goodix_build_psk_read_payload(uint32_t flags, uint32_t length,
                                     uint32_t offset, uint8_t *out, size_t out_cap);

/* Linux community white-box PSK (goodix-fp-dump driver_52xd); TLS uses zero PSK */
size_t goodix_build_psk_write_slice_payload(uint8_t *out, size_t out_cap,
                                            uint32_t slice_off, uint32_t slice_len);
size_t goodix_build_psk_write_community_payload(uint8_t *out, size_t out_cap);

/* Decode raw 12-bit packed (7680 / 7684 B) or 16-bit LE (10240 B) frame into 64x80 uint16 */
bool goodix_decode_raw_frame(const uint8_t *raw, size_t raw_len,
                             uint16_t width, uint16_t height,
                             GoodixRawFrame *out_frame);

/* Frame statistics & empty/saturated frame check */
typedef struct {
    uint32_t nonzero;
    uint16_t min_val;
    uint16_t max_val;
    uint32_t mean;
    uint32_t high_pixels;
} GoodixFrameStats;

void goodix_frame_stats(const GoodixRawFrame *frame, GoodixFrameStats *stats);
bool goodix_frame_is_empty(const GoodixRawFrame *frame, GoodixFrameStats *stats);

#ifdef __cplusplus
}
#endif
