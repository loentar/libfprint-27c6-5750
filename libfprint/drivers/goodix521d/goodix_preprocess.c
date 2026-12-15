#include "goodix_preprocess.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

static uint32_t g_crc32_table[256];
static bool g_crc32_ready = false;

static void init_crc32_table(void) {
    if (g_crc32_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        g_crc32_table[i] = c;
    }
    g_crc32_ready = true;
}

uint32_t goodix_crc32(const void *data, size_t len) {
    init_crc32_table();
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        c = g_crc32_table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

static inline uint16_t median3_u16(uint16_t a, uint16_t b, uint16_t c) {
    /* Matches GoodixEngineAdapter.dll @ 0x080a20 */
    if (a > b) { uint16_t t = a; a = b; b = t; }
    if (c < a) return a;
    if (c < b) return c;
    return b;
}

bool goodix_preprocess_init(GoodixPreprocessCtx *ctx, GoodixSensorType sensor_type) {
    if (!ctx) return false;
    memset(ctx, 0, sizeof(*ctx));
    ctx->cfg = goodix_alg_config_for_sensor(sensor_type);
    ctx->mode = 0;
    ctx->initialized = true;
    goodix_preprocess_init_calidata(ctx);
    return true;
}

void goodix_preprocess_exit(GoodixPreprocessCtx *ctx) {
    if (!ctx) return;
    ctx->initialized = false;
}

void goodix_preprocess_set_mode(GoodixPreprocessCtx *ctx, int mode) {
    if (ctx) ctx->mode = mode;
}

void goodix_preprocess_init_calidata(GoodixPreprocessCtx *ctx) {
    if (!ctx) return;
    memset(&ctx->cali, 0, sizeof(ctx->cali));
    strncpy(ctx->cali.version, GOODIX_PREPROCESS_VERSION, sizeof(ctx->cali.version) - 1);
    ctx->cali.width = ctx->cfg.width;
    ctx->cali.height = ctx->cfg.height;
    ctx->cali.sensor_type = (uint8_t)ctx->cfg.sensor_type;
    ctx->cali.chip_code = ctx->cfg.chip_code;
    ctx->cali.polarity = 1; /* Milan HV/F: finger pulls ADC down from base */
    ctx->cali.calibrated = 0;
    ctx->cali.update_count = 0;

    size_t npix = (size_t)ctx->cfg.width * ctx->cfg.height;
    for (size_t i = 0; i < npix; i++) {
        ctx->cali.base_img[i] = 2048;
        ctx->cali.dyn_base[i] = 2048;
        ctx->cali.kr[i] = 4096; /* 1.0 in Q12 */
        ctx->cali.bad_mask[i] = 0;
    }
    ctx->cali.crc32 = goodix_crc32(&ctx->cali, offsetof(GoodixCaliData, crc32));
}

bool goodix_preprocess_calibrate_base(GoodixPreprocessCtx *ctx,
                                      const GoodixRawFrame *empty_frame) {
    if (!ctx || !ctx->initialized || !empty_frame)
        return false;
    uint16_t w = empty_frame->width;
    uint16_t h = empty_frame->height;
    size_t npix = (size_t)w * h;
    if (npix == 0 || npix > GOODIX_MAX_PIXELS)
        return false;

    ctx->cali.width = w;
    ctx->cali.height = h;
    memcpy(ctx->cali.base_img, empty_frame->pixels, npix * sizeof(uint16_t));
    memcpy(ctx->cali.dyn_base, empty_frame->pixels, npix * sizeof(uint16_t));

    /* Detect stuck/bad pixels by comparing against 4-neighbor median/mean */
    memset(ctx->cali.bad_mask, 0, npix);
    for (uint16_t y = 1; y < h - 1; y++) {
        for (uint16_t x = 1; x < w - 1; x++) {
            size_t idx = (size_t)y * w + x;
            int p = (int)empty_frame->pixels[idx];
            int nb = ((int)empty_frame->pixels[idx - 1] +
                      (int)empty_frame->pixels[idx + 1] +
                      (int)empty_frame->pixels[idx - w] +
                      (int)empty_frame->pixels[idx + w]) / 4;
            if (p == 0 || abs(p - nb) > 500) {
                ctx->cali.bad_mask[idx] = 1;
            }
        }
    }

    ctx->cali.calibrated = 1;
    ctx->cali.update_count++;
    ctx->cali.crc32 = goodix_crc32(&ctx->cali, offsetof(GoodixCaliData, crc32));
    return true;
}

bool goodix_preprocess_update_kr(GoodixPreprocessCtx *ctx,
                                 const GoodixRawFrame *flat_frame) {
    if (!ctx || !ctx->initialized || !flat_frame || !ctx->cali.calibrated)
        return false;
    uint16_t w = flat_frame->width;
    uint16_t h = flat_frame->height;
    if (w != ctx->cali.width || h != ctx->cali.height)
        return false;

    size_t npix = (size_t)w * h;
    double mean_diff = 0.0;
    size_t valid = 0;
    for (size_t i = 0; i < npix; i++) {
        if (ctx->cali.bad_mask[i]) continue;
        int d = abs((int)ctx->cali.base_img[i] - (int)flat_frame->pixels[i]);
        if (d > 20) {
            mean_diff += d;
            valid++;
        }
    }
    if (valid < npix / 4)
        return false;
    mean_diff /= (double)valid;

    for (size_t i = 0; i < npix; i++) {
        int d = abs((int)ctx->cali.base_img[i] - (int)flat_frame->pixels[i]);
        if (d > 20 && !ctx->cali.bad_mask[i]) {
            double gain = mean_diff / (double)d;
            if (gain < 0.5) gain = 0.5;
            if (gain > 2.0) gain = 2.0;
            ctx->cali.kr[i] = (uint16_t)(gain * 4096.0 + 0.5);
        } else {
            ctx->cali.kr[i] = 4096;
        }
    }
    ctx->cali.crc32 = goodix_crc32(&ctx->cali, offsetof(GoodixCaliData, crc32));
    return true;
}

size_t goodix_preprocess_get_calidata_len(const GoodixPreprocessCtx *ctx) {
    (void)ctx;
    return sizeof(GoodixCaliData);
}

bool goodix_preprocess_save_calidata(const GoodixPreprocessCtx *ctx,
                                     uint8_t *out, size_t cap, size_t *out_len) {
    if (!ctx || !out || cap < sizeof(GoodixCaliData))
        return false;
    GoodixCaliData tmp = ctx->cali;
    tmp.crc32 = goodix_crc32(&tmp, offsetof(GoodixCaliData, crc32));
    memcpy(out, &tmp, sizeof(tmp));
    if (out_len) *out_len = sizeof(tmp);
    return true;
}

bool goodix_preprocess_load_calidata(GoodixPreprocessCtx *ctx,
                                     const uint8_t *buf, size_t len) {
    if (!ctx || !buf || len != sizeof(GoodixCaliData))
        return false;
    GoodixCaliData tmp;
    memcpy(&tmp, buf, sizeof(tmp));
    if (strncmp(tmp.version, GOODIX_PREPROCESS_VERSION, sizeof(tmp.version)) != 0)
        return false;
    uint32_t expected = goodix_crc32(&tmp, offsetof(GoodixCaliData, crc32));
    if (expected != tmp.crc32)
        return false;
    ctx->cali = tmp;
    return true;
}

bool goodix_preprocess_frame(GoodixPreprocessCtx *ctx,
                             const GoodixRawFrame *raw,
                             GoodixImage8 *out_img,
                             uint8_t *out_fg_mask) {
    if (!ctx || !ctx->initialized || !raw || !out_img)
        return false;

    uint16_t w = raw->width;
    uint16_t h = raw->height;
    size_t npix = (size_t)w * h;
    if (w < 8 || h < 8 || npix > GOODIX_MAX_PIXELS)
        return false;

    /* Step 1: Copy raw and replicate clean interior onto the 2-pixel hardware border
     * (10019 units leave the outer 2px border unsaturated ~2285 vs interior ~4095,
     * which otherwise creates a false high-contrast frame border). */
    uint16_t work[GOODIX_MAX_PIXELS];
    for (uint16_t y = 0; y < h; y++) {
        uint16_t yy = (y < 2) ? 2 : ((y >= h - 2) ? (uint16_t)(h - 3) : y);
        for (uint16_t x = 0; x < w; x++) {
            uint16_t xx = (x < 2) ? 2 : ((x >= w - 2) ? (uint16_t)(w - 3) : x);
            work[(size_t)y * w + x] = raw->pixels[(size_t)yy * w + xx];
        }
    }

    /* Step 2: Linear silicon FPN subtraction + foreground mask (0x081eb0)
     * When base_img was captured in the linear ADC window (mean 400..3600, std > 10),
     * (base_img - base_mean) is the exact per-pixel capacitive baseline & 4-row/2-col FPN
     * (~124 ADC RMS on GF5298). Subtracting it in linear 12-bit space before local contrast
     * normalization prevents static sensor die patterns from contaminating ridge maps. */
    float corr[GOODIX_MAX_PIXELS];
    uint8_t fg_mask[GOODIX_MAX_PIXELS];
    memset(fg_mask, 1, npix);

    bool use_base = (ctx->cali.calibrated && ctx->cali.width == w && ctx->cali.height == h);
    double base_mean = 3800.0;
    bool base_is_linear_fpn = false;
    if (use_base) {
        double bs = 0.0, bs2 = 0.0;
        int bc = 0;
        for (uint16_t y = 4; y < h - 4; y++) {
            for (uint16_t x = 4; x < w - 4; x++) {
                double bv = (double)ctx->cali.base_img[(size_t)y * w + x];
                bs += bv;
                bs2 += bv * bv;
                bc++;
            }
        }
        if (bc > 0) {
            base_mean = bs / (double)bc;
            double bvar = (bs2 / (double)bc) - base_mean * base_mean;
            double bstd = sqrt(bvar > 0.0 ? bvar : 0.0);
            if (base_mean > 400.0 && base_mean < 3600.0 && bstd > 10.0)
                base_is_linear_fpn = true;
        }
    }

    size_t fg_pixels = 0;
    if (base_is_linear_fpn) {
        /* Linear FPN mode: subtract zero-mean per-pixel capacitive offset on active pixels only */
        double fg_corr_sum = 0.0;
        for (uint16_t y = 0; y < h; y++) {
            uint16_t yy = (y < 2) ? 2 : ((y >= h - 2) ? (uint16_t)(h - 3) : y);
            for (uint16_t x = 0; x < w; x++) {
                uint16_t xx = (x < 2) ? 2 : ((x >= w - 2) ? (uint16_t)(w - 3) : x);
                size_t idx = (size_t)y * w + x;
                size_t bidx = (size_t)yy * w + xx;
                if (work[idx] <= 16 || work[idx] >= 3850) {
                    fg_mask[idx] = 0;
                    corr[idx] = 0.0f;
                } else {
                    float fpn = (float)((double)ctx->cali.base_img[bidx] - base_mean);
                    float clean = (float)work[idx] - fpn;
                    float gain = (float)ctx->cali.kr[idx] / 4096.0f;
                    /* Invert polarity so finger ridges (lower ADC) are bright */
                    corr[idx] = (ctx->cali.polarity ? (4095.0f - clean) : clean) * gain;
                    fg_mask[idx] = 1;
                    fg_corr_sum += corr[idx];
                    fg_pixels++;
                }
            }
        }
        /* Fill empty/background pixels with foreground mean so 9x9 local norm sees zero step */
        float bg_fill = (fg_pixels > 0) ? (float)(fg_corr_sum / (double)fg_pixels) : 0.0f;
        for (size_t i = 0; i < npix; i++) {
            if (!fg_mask[i])
                corr[i] = bg_fill;
        }
    } else {
        /* Saturated-base or uncalibrated mode */
        uint16_t fallback_base = 3800;
        if (!use_base) {
            uint32_t sum = 0;
            for (size_t i = 0; i < npix; i++) sum += work[i];
            uint32_t mean = sum / (uint32_t)npix;
            fallback_base = (uint16_t)(mean + 600 > 4095 ? 4095 : mean + 600);
        }

        int64_t fg_sum = 0, bg_sum = 0;
        int32_t fg_cnt = 0, bg_cnt = 0;
        int32_t diff_buf[GOODIX_MAX_PIXELS];

        for (uint16_t y = 0; y < h; y++) {
            uint16_t yy = (y < 2) ? 2 : ((y >= h - 2) ? (uint16_t)(h - 3) : y);
            for (uint16_t x = 0; x < w; x++) {
                uint16_t xx = (x < 2) ? 2 : ((x >= w - 2) ? (uint16_t)(w - 3) : x);
                size_t idx = (size_t)y * w + x;
                size_t bidx = (size_t)yy * w + xx;
                int b = use_base ? (int)ctx->cali.base_img[bidx] : (int)fallback_base;
                int d = ctx->cali.polarity ? (b - (int)work[idx]) : ((int)work[idx] - b);
                diff_buf[idx] = d;
                if (d > 50) {
                    fg_sum += d;
                    fg_cnt++;
                } else {
                    bg_sum += d;
                    bg_cnt++;
                }
            }
        }

        int32_t fg_thresh = 50;
        if (fg_cnt > 0 && bg_cnt > 0) {
            int32_t fg_mean = (int32_t)(fg_sum / fg_cnt);
            int32_t bg_mean = (int32_t)(bg_sum / bg_cnt);
            fg_thresh = bg_mean + (fg_mean - bg_mean) / 4;
            if (fg_thresh < 25) fg_thresh = 25;
        }

        for (size_t i = 0; i < npix; i++) {
            if (work[i] == 0 || work[i] >= 4095) {
                fg_mask[i] = 0;
            } else if (use_base && diff_buf[i] < fg_thresh) {
                fg_mask[i] = 0;
            } else {
                fg_mask[i] = 1;
                fg_pixels++;
            }
            float gain = use_base ? ((float)ctx->cali.kr[i] / 4096.0f) : 1.0f;
            corr[i] = (float)diff_buf[i] * gain;
        }
    }

    if (!base_is_linear_fpn && fg_pixels < 64) {
        memset(fg_mask, 1, npix);
        fg_pixels = npix;
    }

    /* Step 2b: Residual 8-subchannel (y%4, x%2) ADC bank DC equalization.
     * Guarantees zero 4-row / 2-column hardware stripe leaks into ridge features even
     * after dynamic DAC shifts or without a linear base frame. */
    {
        double bank_sum[8] = {0};
        int bank_cnt[8] = {0};
        double all_sum = 0.0;
        int all_cnt = 0;
        for (uint16_t y = 2; y < h - 2; y++) {
            for (uint16_t x = 2; x < w - 2; x++) {
                size_t idx = (size_t)y * w + x;
                if (!fg_mask[idx]) continue;
                int b = (int)((y & 3u) * 2u + (x & 1u));
                bank_sum[b] += corr[idx];
                bank_cnt[b]++;
                all_sum += corr[idx];
                all_cnt++;
            }
        }
        if (all_cnt >= 128) {
            double global_m = all_sum / (double)all_cnt;
            float offset[8] = {0};
            for (int b = 0; b < 8; b++) {
                if (bank_cnt[b] >= 16)
                    offset[b] = (float)(bank_sum[b] / (double)bank_cnt[b] - global_m);
            }
            for (uint16_t y = 0; y < h; y++) {
                for (uint16_t x = 0; x < w; x++) {
                    int b = (int)((y & 3u) * 2u + (x & 1u));
                    corr[(size_t)y * w + x] -= offset[b];
                }
            }
        }
    }

    /* Step 3: Repair bad pixels via 3x3 neighbor median */
    for (uint16_t y = 1; y < h - 1; y++) {
        for (uint16_t x = 1; x < w - 1; x++) {
            size_t idx = (size_t)y * w + x;
            if (ctx->cali.bad_mask[idx] || work[idx] == 0 || work[idx] == 4095) {
                uint16_t a = (uint16_t)fmaxf(0.0f, fminf(4095.0f, corr[idx - 1] + 2048.0f));
                uint16_t b = (uint16_t)fmaxf(0.0f, fminf(4095.0f, corr[idx + 1] + 2048.0f));
                uint16_t c = (uint16_t)fmaxf(0.0f, fminf(4095.0f, corr[idx - w] + 2048.0f));
                corr[idx] = (float)median3_u16(a, b, c) - 2048.0f;
            }
        }
    }

    /* Step 4: Local 9x9 zero-mean unit-variance ridge contrast normalization
     * Eliminates uneven finger pressure, global base drift, and border rings. */
    out_img->width = w;
    out_img->height = h;
    const int rad = 4;
    for (uint16_t y = 0; y < h; y++) {
        int y0 = (y > rad) ? (int)y - rad : 0;
        int y1 = (y + rad < h) ? (int)y + rad : (int)h - 1;
        for (uint16_t x = 0; x < w; x++) {
            int x0 = (x > rad) ? (int)x - rad : 0;
            int x1 = (x + rad < w) ? (int)x + rad : (int)w - 1;
            double s = 0.0, s2 = 0.0;
            int cnt = 0;
            for (int yy = y0; yy <= y1; yy++) {
                const float *row = corr + (size_t)yy * w;
                for (int xx = x0; xx <= x1; xx++) {
                    double val = row[xx];
                    s += val;
                    s2 += val * val;
                    cnt++;
                }
            }
            double mean = s / (double)cnt;
            double var = (s2 / (double)cnt) - mean * mean;
            double sd = sqrt(var > 0.0 ? var : 0.0);
            if (sd < 35.0) sd = 35.0; /* prevents amplifying flat background noise */
            size_t idx = (size_t)y * w + x;
            double norm_v = 128.0 + ((double)corr[idx] - mean) * (58.0 / sd);
            if (norm_v < 0.0) norm_v = 0.0;
            if (norm_v > 255.0) norm_v = 255.0;
            out_img->pixels[idx] = (uint8_t)(norm_v + 0.5);
        }
    }

    /* Step 5: Light 3x3 edge-preserving smoothing (suppresses single-pixel ADC noise) */
    uint8_t tmp8[GOODIX_MAX_PIXELS];
    memcpy(tmp8, out_img->pixels, npix);
    for (uint16_t y = 1; y < h - 1; y++) {
        for (uint16_t x = 1; x < w - 1; x++) {
            size_t idx = (size_t)y * w + x;
            int v = (int)tmp8[idx] * 4 +
                    (int)tmp8[idx - 1] + (int)tmp8[idx + 1] +
                    (int)tmp8[idx - w] + (int)tmp8[idx + w];
            out_img->pixels[idx] = (uint8_t)((v + 4) / 8);
        }
    }

    out_img->coverage = (uint8_t)((fg_pixels * 100u) / npix);
    if (out_fg_mask)
        memcpy(out_fg_mask, fg_mask, npix);

    return true;
}
