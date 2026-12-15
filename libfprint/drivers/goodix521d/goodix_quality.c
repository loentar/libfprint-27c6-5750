#include "goodix_quality.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Exact block OCL computation matching GoodixEngineAdapter.dll @ 0x050da0..0x051049:
 *   Gxx = mean(gx*gx), Gyy = mean(gy*gy), Gxy = mean(gx*gy)
 *   det = Gxx * Gyy - Gxy * Gxy
 *   tr_half = (Gxx + Gyy) / 2
 *   ocl_q16 = 65536 - clamp((det << 16) / (tr_half * tr_half + 1), 0, 65536) */
static bool compute_block_ocl(const int32_t *gx, const int32_t *gy, const int32_t *gmag,
                              int w, int x0, int y0, int bw, int bh,
                              uint32_t *out_ocl_q16) {
    int64_t mag_sum = 0;
    int32_t valid = 0;
    int total = bw * bh;

    for (int y = y0; y < y0 + bh; y++) {
        for (int x = x0; x < x0 + bw; x++) {
            int32_t m = gmag[y * w + x];
            if (m > 0) {
                mag_sum += m;
                valid++;
            }
        }
    }
    if (valid < total / 2) {
        *out_ocl_q16 = 0;
        return false;
    }

    int32_t thresh = (int32_t)((mag_sum + valid / 2) / valid);
    if (thresh < 25) thresh = 25; /* 0x19 from 0x050ea2 */

    int64_t s_xx = 0, s_yy = 0, s_xy = 0;
    int32_t cnt = 0;
    for (int y = y0; y < y0 + bh; y++) {
        for (int x = x0; x < x0 + bw; x++) {
            int idx = y * w + x;
            if (gmag[idx] >= thresh) {
                int64_t dx = gx[idx];
                int64_t dy = gy[idx];
                s_xx += dx * dx;
                s_yy += dy * dy;
                s_xy += dx * dy;
                cnt++;
            }
        }
    }

    /* Require >= total / 6 active gradient pixels (0x2aaaaaab * total >> 32) */
    if (cnt < total / 6 || cnt == 0) {
        *out_ocl_q16 = 0;
        return false;
    }

    int64_t m_xx = (s_xx + cnt / 2) / cnt;
    int64_t m_yy = (s_yy + cnt / 2) / cnt;
    int64_t m_xy = (s_xy + cnt / 2) / cnt;

    int64_t det = m_xx * m_yy - m_xy * m_xy;
    int64_t tr_half = (m_xx + m_yy) / 2;
    int64_t denom = tr_half * tr_half + 1;
    int64_t ratio = (det << 16) / denom;
    if (ratio < 0) ratio = 0;
    int64_t ocl = 65536 - ratio;
    if (ocl < 0) ocl = 0;
    if (ocl > 65536) ocl = 65536;

    *out_ocl_q16 = (uint32_t)ocl;
    return true;
}

bool goodix_get_quality(GoodixImage8 *img,
                        const uint8_t *fg_mask,
                        GoodixQualityInfo *out_info) {
    if (!img || img->width < 16 || img->height < 16)
        return false;

    int w = img->width;
    int h = img->height;
    size_t npix = (size_t)w * h;

    int32_t gx[GOODIX_MAX_PIXELS];
    int32_t gy[GOODIX_MAX_PIXELS];
    int32_t gmag[GOODIX_MAX_PIXELS];
    memset(gx, 0, npix * sizeof(int32_t));
    memset(gy, 0, npix * sizeof(int32_t));
    memset(gmag, 0, npix * sizeof(int32_t));

    /* 3x3 Sobel gradients (0x050b10) */
    for (int y = 1; y < h - 1; y++) {
        for (int x = 1; x < w - 1; x++) {
            int idx = y * w + x;
            if (fg_mask && !fg_mask[idx])
                continue;
            int p00 = img->pixels[(y - 1) * w + (x - 1)];
            int p01 = img->pixels[(y - 1) * w + x];
            int p02 = img->pixels[(y - 1) * w + (x + 1)];
            int p10 = img->pixels[y * w + (x - 1)];
            int p12 = img->pixels[y * w + (x + 1)];
            int p20 = img->pixels[(y + 1) * w + (x - 1)];
            int p21 = img->pixels[(y + 1) * w + x];
            int p22 = img->pixels[(y + 1) * w + (x + 1)];

            int dx = (p02 + 2 * p12 + p22) - (p00 + 2 * p10 + p20);
            int dy = (p20 + 2 * p21 + p22) - (p00 + 2 * p01 + p02);
            gx[idx] = dx;
            gy[idx] = dy;
            gmag[idx] = abs(dx) + abs(dy);
        }
    }

    /* Evaluate 8x8 overlapping blocks (step 4) across interior */
    const int blk = 8;
    const int step = 4;
    uint64_t ocl_sum = 0;
    uint32_t valid_blocks = 0;
    uint32_t total_blocks = 0;

    for (int y = 2; y + blk <= h - 2; y += step) {
        for (int x = 2; x + blk <= w - 2; x += step) {
            total_blocks++;
            uint32_t ocl = 0;
            if (compute_block_ocl(gx, gy, gmag, w, x, y, blk, blk, &ocl)) {
                /* Only count ridge-structured blocks */
                if (ocl >= 16384) {
                    ocl_sum += ocl;
                    valid_blocks++;
                }
            }
        }
    }

    uint32_t mean_ocl = valid_blocks ? (uint32_t)(ocl_sum / valid_blocks) : 0;
    uint8_t coverage = total_blocks ? (uint8_t)((valid_blocks * 100u) / total_blocks) : 0;
    /* Scale Q16 OCL (0..65536) into Goodix quality 0..100 */
    uint32_t q = (mean_ocl * 100u) / 65536u;
    if (q > 100u) q = 100u;

    img->quality = (uint8_t)q;
    img->coverage = coverage;

    if (out_info) {
        out_info->quality = (uint8_t)q;
        out_info->coverage = coverage;
        out_info->valid_blocks = valid_blocks;
        out_info->total_blocks = total_blocks;
        out_info->mean_ocl_q16 = mean_ocl;
    }
    return true;
}

bool goodix_sensor_check(const GoodixRawFrame *raw_frame,
                         const GoodixRawFrame *base_frame,
                         GoodixSensorCheckResult *out_result) {
    if (!raw_frame || !out_result)
        return false;
    memset(out_result, 0, sizeof(*out_result));

    uint16_t w = raw_frame->width;
    uint16_t h = raw_frame->height;
    size_t npix = (size_t)w * h;
    if (npix == 0 || npix > GOODIX_MAX_PIXELS)
        return false;

    double sum_sq = 0.0;
    for (size_t i = 0; i < npix; i++) {
        uint16_t p = raw_frame->pixels[i];
        if (p == 0) out_result->stuck_low_pixels++;
        if (p >= 4095) out_result->stuck_high_pixels++;
        if (base_frame && base_frame->width == w && base_frame->height == h) {
            double d = (double)p - (double)base_frame->pixels[i];
            sum_sq += d * d;
            if (fabs(d) > 800.0) out_result->outlier_pixels++;
        }
    }
    out_result->noise_rms = (float)sqrt(sum_sq / (double)npix);
    out_result->healthy = (out_result->stuck_low_pixels < npix / 16) &&
                          (out_result->outlier_pixels < npix / 4);
    return true;
}
