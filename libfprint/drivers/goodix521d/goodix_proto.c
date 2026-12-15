#include "goodix_proto.h"

#include <string.h>

const uint8_t goodix_psk_zero[32] = {0};

const uint8_t goodix_psk_10034[32] = {
    0x85, 0xc1, 0x98, 0xda, 0x3a, 0x72, 0x40, 0xe2,
    0x22, 0x1f, 0x5d, 0x5a, 0xfa, 0x4b, 0x43, 0x43,
    0x56, 0xc7, 0x45, 0xbb, 0x77, 0xb5, 0x39, 0x13,
    0x92, 0xe9, 0x5d, 0x0f, 0x4a, 0x39, 0xa4, 0x27,
};

const uint8_t goodix_pmk_hash_10019[32] = {
    0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77,
    0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20,
    0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3,
    0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25,
};

const uint8_t goodix_pmk_hash_10034[32] = {
    0x8b, 0x20, 0xe9, 0xbf, 0x65, 0x9c, 0x6e, 0x34,
    0xe2, 0x78, 0x81, 0x61, 0x20, 0x10, 0xb1, 0xb4,
    0x67, 0xc3, 0x78, 0xf3, 0xe1, 0x33, 0x34, 0xc5,
    0x7f, 0xb6, 0x3f, 0xae, 0x96, 0x0e, 0x7c, 0x89,
};

size_t goodix521d_encode_protocol(uint8_t cmd, const uint8_t *payload,
                              size_t payload_len, bool use_checksum,
                              uint8_t *out, size_t out_cap) {
    size_t total = 3 + payload_len + 1;
    if (!out || out_cap < total || payload_len > 0xFFFE)
        return 0;

    uint16_t len_field = (uint16_t)(payload_len + 1);
    out[0] = cmd;
    out[1] = (uint8_t)(len_field & 0xFF);
    out[2] = (uint8_t)((len_field >> 8) & 0xFF);
    if (payload_len > 0 && payload)
        memcpy(out + 3, payload, payload_len);

    if (use_checksum) {
        uint32_t sum = 0;
        for (size_t i = 0; i < 3 + payload_len; i++)
            sum += out[i];
        out[3 + payload_len] = (uint8_t)((0xAAu - sum) & 0xFFu);
    } else {
        out[3 + payload_len] = 0x88;
    }
    return total;
}

size_t goodix521d_encode_pack(uint8_t flags, const uint8_t *payload,
                          size_t payload_len, uint8_t *out, size_t out_cap) {
    size_t total = 4 + payload_len;
    if (!out || out_cap < total || payload_len > 0xFFFF)
        return 0;

    out[0] = flags;
    out[1] = (uint8_t)(payload_len & 0xFF);
    out[2] = (uint8_t)((payload_len >> 8) & 0xFF);
    out[3] = (uint8_t)((out[0] + out[1] + out[2]) & 0xFF);
    if (payload_len > 0 && payload)
        memcpy(out + 4, payload, payload_len);
    return total;
}

bool goodix521d_decode_pack(const uint8_t *data, size_t len,
                        uint8_t *out_flags, const uint8_t **out_body,
                        size_t *out_body_len) {
    if (!data || len < 4)
        return false;
    uint8_t csum = (uint8_t)((data[0] + data[1] + data[2]) & 0xFF);
    if (csum != data[3])
        return false;
    uint16_t body_len = (uint16_t)data[1] | ((uint16_t)data[2] << 8);
    if (len < (size_t)(4 + body_len))
        return false;
    if (out_flags) *out_flags = data[0];
    if (out_body) *out_body = data + 4;
    if (out_body_len) *out_body_len = body_len;
    return true;
}

bool goodix521d_decode_protocol(const uint8_t *body, size_t body_len,
                            uint8_t *out_cmd, const uint8_t **out_payload,
                            size_t *out_payload_len) {
    if (!body || body_len < 4)
        return false;
    uint16_t len_field = (uint16_t)body[1] | ((uint16_t)body[2] << 8);
    if (len_field < 1 || (size_t)(2 + len_field) >= body_len)
        return false;
    size_t csum_pos = (size_t)(2 + len_field);
    uint32_t sum = 0;
    for (size_t i = 0; i < csum_pos; i++)
        sum += body[i];
    uint8_t expected = (uint8_t)((0xAAu - sum) & 0xFFu);
    if (body[csum_pos] != expected && body[csum_pos] != 0x88)
        return false;
    if (out_cmd) *out_cmd = body[0];
    if (out_payload) *out_payload = body + 3;
    if (out_payload_len) *out_payload_len = (size_t)(len_field - 1);
    return true;
}

size_t goodix_build_get_image_payload(const GoodixGetImageReq *req,
                                      uint8_t *out, size_t out_cap) {
    if (!req || !out || req->dac_count > 4)
        return 0;
    size_t len = 2 + (size_t)req->dac_count * 2;
    if (out_cap < len)
        return 0;

    /* Exact bit encoding from Wbdi.dll _HvMcuGetImage (0x053688..0x05375a) */
    uint8_t flags = req->tx_enable ? 0x01 : 0x81;
    if (req->use_dac)
        flags |= 0x40;
    if (req->hv_mode)
        flags |= 0x04;

    out[0] = flags;
    out[1] = req->mode_byte;
    for (uint8_t i = 0; i < req->dac_count; i++) {
        out[2 + i * 2]     = (uint8_t)(req->dac[i] & 0xFF);
        out[2 + i * 2 + 1] = (uint8_t)((req->dac[i] >> 8) & 0xFF);
    }
    return len;
}

const uint8_t goodix_521d_fdt_mode_payload[27] = {
    0x0d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27,
    0x01, 0x23, 0x01, 0x8d, 0x8d, 0x86, 0x86,
    0x97, 0x97, 0x8f, 0x8f, 0x9b, 0x9b, 0x92,
    0x92, 0x96, 0x96, 0x8c, 0x8c, 0x01,
};

static inline uint16_t clamp_dac_u16(int v) {
    if (v < 0) return 0;
    if (v > 0x1FF) return 0x1FF;
    return (uint16_t)v;
}

void goodix_build_521d_image_payload(const GoodixOtpInfo *otp,
                                     bool is_10034,
                                     int dac_delta,
                                     uint8_t out[10]) {
    uint16_t v0, v1, v2, v3;
    /* dac_h[] from a CRC-failed OTP is not trustworthy (0x1fa blacks this sensor out).
     * goodix-fp-dump's 10019 finger capture uses ~0x00a7/0x00a1. */
    if (otp && otp->valid && otp->dac_h[0] != 0) {
        v0 = clamp_dac_u16((int)otp->dac_h[0] + dac_delta);
        v1 = clamp_dac_u16((int)(otp->dac_h[1] ? otp->dac_h[1] : otp->dac_h[0]) + dac_delta);
        v2 = clamp_dac_u16((int)(otp->dac_h[2] ? otp->dac_h[2] : otp->dac_h[0]) + dac_delta);
        v3 = clamp_dac_u16((int)(otp->dac_h[3] ? otp->dac_h[3] : otp->dac_h[0]) + dac_delta);
    } else if (otp && otp->raw_len > 0x30 && otp->raw[0] == 'W') {
        v0 = clamp_dac_u16((int)otp->raw[0x2D] + dac_delta);
        v1 = clamp_dac_u16((int)otp->raw[0x2E] + dac_delta);
        v2 = clamp_dac_u16((int)otp->raw[0x2F] + dac_delta);
        v3 = clamp_dac_u16((int)otp->raw[0x30] + dac_delta);
    } else if (otp && otp->raw_len > 0x2E &&
               otp->raw[0x1A] && otp->raw[0x2C] && otp->raw[0x2D] && otp->raw[0x2E]) {
        v0 = clamp_dac_u16((int)otp->raw[0x1A] + dac_delta);
        v1 = clamp_dac_u16((int)otp->raw[0x2C] + dac_delta);
        v2 = clamp_dac_u16((int)otp->raw[0x2D] + dac_delta);
        v3 = clamp_dac_u16((int)otp->raw[0x2E] + dac_delta);
    } else {
        v0 = clamp_dac_u16(0x00a7 + dac_delta);
        v1 = clamp_dac_u16(0x00a1 + dac_delta);
        v2 = clamp_dac_u16(0x00a7 + dac_delta);
        v3 = clamp_dac_u16(0x00a3 + dac_delta);
    }

    /* 0x45/0x01 decrypt to a black 7684-byte frame on GFUSB_GM168SEC_APP_10019.
     * 0x43 returns the ADC image on this firmware. */
    out[0] = is_10034 ? 0x45 : 0x43;
    out[1] = 0x03;
    out[2] = (uint8_t)(v0 & 0xFF); out[3] = (uint8_t)(v0 >> 8);
    out[4] = (uint8_t)(v1 & 0xFF); out[5] = (uint8_t)(v1 >> 8);
    out[6] = (uint8_t)(v2 & 0xFF); out[7] = (uint8_t)(v2 >> 8);
    out[8] = (uint8_t)(v3 & 0xFF); out[9] = (uint8_t)(v3 >> 8);
}

void goodix_build_521d_fdt_down_payload(const GoodixOtpInfo *otp,
                                        bool wait_irq,
                                        uint8_t out[40]) {
    /* driver_52xd finger-down payload, 39 bytes on the wire (index 39 unused). */
    static const uint8_t tmpl[40] = {
        0x9c, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27,
        0x01, 0x23, 0x01, 0x8d, 0x8d, 0x86, 0x86,
        0x97, 0x97, 0x8f, 0x8f, 0x9b, 0x9b, 0x92,
        0x92, 0x96, 0x96, 0x8c, 0x8c, 0x00, 0x00,
        0x05, 0x03, 0xa7, 0x00, 0xa1, 0x00, 0xa7,
        0x00, 0xa3, 0x00, 0x00, 0x00,
    };
    memcpy(out, tmpl, 40);
    /* WBR344. DAC run is bd ab ac aa at 0x2D. Do not copy 0x00 into the
     * threshold slots; that disables the comparator and the wait never fires. */
    if (otp && otp->raw_len > 0x30 && otp->raw[0] == 'W') {
        out[30] = otp->raw[0x2D];
        out[32] = otp->raw[0x2E];
        out[34] = otp->raw[0x2F];
        out[36] = otp->raw[0x30];
    } else if (otp && otp->raw_len > 0x2E &&
               otp->raw[0x21] && otp->raw[0x1A] && otp->raw[0x2C]) {
        out[2]  = otp->raw[0x21];
        out[4]  = otp->raw[0x29];
        out[6]  = otp->raw[0x2A];
        out[8]  = otp->raw[0x2B];
        out[30] = otp->raw[0x1A];
        out[32] = otp->raw[0x2C];
        out[34] = otp->raw[0x2D];
        out[36] = otp->raw[0x2E];
    }
    out[26] = wait_irq ? 0x01 : 0x00;
}

size_t goodix_build_fdt_payload(uint8_t op, bool has_base,
                                const uint8_t *fdt_base, size_t base_len,
                                uint8_t *out, size_t out_cap) {
    size_t len = 2 + (has_base ? base_len : 0);
    if (!out || out_cap < len)
        return 0;
    out[0] = op;
    out[1] = has_base ? 0x01 : 0x00;
    if (has_base && fdt_base && base_len > 0)
        memcpy(out + 2, fdt_base, base_len);
    return len;
}

static void
goodix_build_psk_write_inner (uint8_t inner[132], size_t *inner_len_out)
{
    static const uint8_t pre_flags[10] = {
        0x56, 0xa5, 0xbb, 0x95, 0x6b, 0x7c, 0x8d, 0x9e, 0x00, 0x00,
    };
    static const uint8_t white_box[114] = {
        0xec, 0x35, 0xae, 0x3a, 0xbb, 0x45, 0xed, 0x3f, 0x12, 0xc4, 0x75, 0x1f, 0x1e, 0x5c, 0x2c, 0xc0,
        0x5b, 0x3c, 0x54, 0x52, 0xe9, 0x10, 0x4d, 0x9f, 0x2a, 0x31, 0x18, 0x64, 0x4f, 0x37, 0xa0, 0x4b,
        0x6f, 0xd6, 0x6b, 0x1d, 0x97, 0xcf, 0x80, 0xf1, 0x34, 0x5f, 0x76, 0xc8, 0x4f, 0x03, 0xff, 0x30,
        0xbb, 0x51, 0xbf, 0x30, 0x82, 0xf2, 0xa9, 0x87, 0x5c, 0x41, 0xe6, 0x59, 0x2c, 0xd2, 0xa2, 0xf9,
        0xe6, 0x08, 0x09, 0xb1, 0x7b, 0x53, 0x16, 0x03, 0x7b, 0x69, 0xbb, 0x2f, 0xa5, 0xd4, 0xc8, 0xac,
        0x31, 0xed, 0xb3, 0x39, 0x40, 0x46, 0xec, 0x06, 0xbb, 0xda, 0xcc, 0x57, 0xda, 0x6a, 0x75, 0x6c,
        0x5c,
    };
    const uint32_t flags = GOODIX_PSK_WRITE_FLAGS;
    const uint32_t wb_len = (uint32_t) sizeof (white_box);
    const uint32_t inner_len = 10 + 4 + 4 + wb_len;

    memcpy (inner, pre_flags, sizeof (pre_flags));
    inner[10] = (uint8_t)(flags);
    inner[11] = (uint8_t)(flags >> 8);
    inner[12] = (uint8_t)(flags >> 16);
    inner[13] = (uint8_t)(flags >> 24);
    inner[14] = (uint8_t)(wb_len);
    inner[15] = (uint8_t)(wb_len >> 8);
    inner[16] = (uint8_t)(wb_len >> 16);
    inner[17] = (uint8_t)(wb_len >> 24);
    memcpy (inner + 18, white_box, wb_len);
    *inner_len_out = inner_len;
}

size_t goodix_build_psk_write_slice_payload(uint8_t *out, size_t out_cap,
                                            uint32_t slice_off, uint32_t slice_len) {
    uint8_t inner[132];
    size_t inner_len = 0;

    goodix_build_psk_write_inner (inner, &inner_len);
    if (slice_off + slice_len > inner_len)
        return 0;
    if (!out || out_cap < 12 + slice_len)
        return 0;

    out[0] = (uint8_t)(inner_len);
    out[1] = (uint8_t)(inner_len >> 8);
    out[2] = (uint8_t)(inner_len >> 16);
    out[3] = (uint8_t)(inner_len >> 24);
    out[4] = (uint8_t)(slice_len);
    out[5] = (uint8_t)(slice_len >> 8);
    out[6] = (uint8_t)(slice_len >> 16);
    out[7] = (uint8_t)(slice_len >> 24);
    out[8] = (uint8_t)(slice_off);
    out[9] = (uint8_t)(slice_off >> 8);
    out[10] = (uint8_t)(slice_off >> 16);
    out[11] = (uint8_t)(slice_off >> 24);
    memcpy (out + 12, inner + slice_off, slice_len);

    return 12 + slice_len;
}

size_t goodix_build_psk_write_community_payload(uint8_t *out, size_t out_cap) {
    return goodix_build_psk_write_slice_payload (out, out_cap, 0, 114);
}

size_t goodix_build_psk_read_payload(uint32_t flags, uint32_t length,
                                     uint32_t offset, uint8_t *out, size_t out_cap) {
    if (!out || out_cap < 16)
        return 0;
    /* Match g521d.py / geneva.c PresetPskReadG: [len:4][off:4][flags:4][0:4] */
    out[0]  = (uint8_t)(length & 0xFF);
    out[1]  = (uint8_t)((length >> 8) & 0xFF);
    out[2]  = (uint8_t)((length >> 16) & 0xFF);
    out[3]  = (uint8_t)((length >> 24) & 0xFF);
    out[4]  = (uint8_t)(offset & 0xFF);
    out[5]  = (uint8_t)((offset >> 8) & 0xFF);
    out[6]  = (uint8_t)((offset >> 16) & 0xFF);
    out[7]  = (uint8_t)((offset >> 24) & 0xFF);
    out[8]  = (uint8_t)(flags & 0xFF);
    out[9]  = (uint8_t)((flags >> 8) & 0xFF);
    out[10] = (uint8_t)((flags >> 16) & 0xFF);
    out[11] = (uint8_t)((flags >> 24) & 0xFF);
    out[12] = out[13] = out[14] = out[15] = 0;
    return 16;
}

bool goodix_decode_raw_frame(const uint8_t *raw, size_t raw_len,
                             uint16_t width, uint16_t height,
                             GoodixRawFrame *out_frame) {
    if (!raw || !out_frame || width == 0 || height == 0)
        return false;
    size_t npix = (size_t)width * height;
    if (npix > GOODIX_MAX_PIXELS)
        return false;

    size_t packed_len = (npix / 4) * 6;
    size_t le16_len = npix * 2;

    out_frame->width = width;
    out_frame->height = height;

    if (raw_len == packed_len || raw_len == packed_len + 4) {
        /* 4 pixels (12-bit each) packed into 6 bytes */
        size_t o = 0;
        for (size_t i = 0; i + 5 < packed_len; i += 6) {
            uint8_t b0 = raw[i + 0];
            uint8_t b1 = raw[i + 1];
            uint8_t b2 = raw[i + 2];
            uint8_t b3 = raw[i + 3];
            uint8_t b4 = raw[i + 4];
            uint8_t b5 = raw[i + 5];

            out_frame->pixels[o + 0] = (uint16_t)(((b0 & 0x0Fu) << 8) | b1);
            out_frame->pixels[o + 1] = (uint16_t)(((uint16_t)b3 << 4) | (b0 >> 4));
            out_frame->pixels[o + 2] = (uint16_t)(((b5 & 0x0Fu) << 8) | b2);
            out_frame->pixels[o + 3] = (uint16_t)(((uint16_t)b4 << 4) | (b5 >> 4));
            o += 4;
        }
        return true;
    }

    if (raw_len == le16_len) {
        for (size_t i = 0; i < npix; i++) {
            out_frame->pixels[i] = (uint16_t)((uint16_t)raw[i * 2] |
                                              ((uint16_t)raw[i * 2 + 1] << 8));
        }
        return true;
    }

    return false;
}

void goodix_frame_stats(const GoodixRawFrame *frame, GoodixFrameStats *stats) {
    if (!frame || !stats)
        return;
    size_t npix = (size_t)frame->width * frame->height;
    uint32_t sum = 0;
    uint32_t nz = 0;
    uint32_t hi = 0;
    uint16_t mn = 0xFFFF;
    uint16_t mx = 0;

    for (size_t i = 0; i < npix; i++) {
        uint16_t p = frame->pixels[i];
        sum += p;
        if (p != 0) nz++;
        if (p < mn) mn = p;
        if (p > mx) mx = p;
        if (p >= 2800) hi++;
    }
    stats->nonzero = nz;
    stats->min_val = (npix > 0) ? mn : 0;
    stats->max_val = mx;
    stats->mean = (npix > 0) ? (sum / (uint32_t)npix) : 0;
    stats->high_pixels = hi;
}

bool goodix_frame_is_empty(const GoodixRawFrame *frame, GoodixFrameStats *stats) {
    GoodixFrameStats local;
    goodix_frame_stats(frame, &local);
    if (stats) *stats = local;

    size_t npix = (size_t)frame->width * frame->height;
    if (local.nonzero == 0)
        return true;
    /* Baseline empty frame: mean ~1900..2200, very few high pixels */
    if (local.mean >= 1900 && local.mean <= 2200 && local.high_pixels <= 16)
        return true;
    /* Uniform saturation empty (flat ~3850); not ridge contrast (low mean + bright ridges) */
    if (local.high_pixels >= (uint32_t)(npix / 4) && local.mean >= 2400)
        return true;
    /* One ADC bank pegged and the other three dark: mean ~= 4095/4, no finger. */
    if (local.min_val <= 16 &&
        local.mean >= 800 && local.mean <= 1300 &&
        local.high_pixels >= (uint32_t)(npix / 5) &&
        local.high_pixels <= (uint32_t)(npix / 3))
        return true;
    if (local.max_val >= 4000 && local.mean >= 3200)
        return true;
    return false;
}
