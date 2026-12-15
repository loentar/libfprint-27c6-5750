#include "goodix_liveness.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

const char *goodix_liveness_version(void) {
    return GOODIX_LIVENESS_VERSION;
}

/* Map 8-bit LBP code to uniform bin [0..58] (58 uniform patterns + 1 non-uniform bin) */
static uint8_t lbp_uniform_bin(uint8_t code) {
    int transitions = 0;
    for (int b = 0; b < 8; b++) {
        int b0 = (code >> b) & 1;
        int b1 = (code >> ((b + 1) & 7)) & 1;
        if (b0 != b1) transitions++;
    }
    if (transitions > 2)
        return 58;
    int ones = 0;
    for (int b = 0; b < 8; b++) ones += (code >> b) & 1;
    if (ones == 0) return 0;
    if (ones == 8) return 57;
    /* Find start of 1-run */
    int start = 0;
    for (int b = 0; b < 8; b++) {
        int prev = (code >> ((b + 7) & 7)) & 1;
        int cur = (code >> b) & 1;
        if (prev == 0 && cur == 1) { start = b; break; }
    }
    return (uint8_t)(1 + (ones - 1) * 8 + start);
}

bool goodix_liveness_detect(const GoodixRawFrame *raw,
                            const GoodixCaliData *cali,
                            const GoodixImage8 *enhanced,
                            GoodixLivenessResult *out_res) {
    if (!out_res || (!raw && !enhanced))
        return false;
    memset(out_res, 0, sizeof(*out_res));

    uint16_t w = enhanced ? enhanced->width : raw->width;
    uint16_t h = enhanced ? enhanced->height : raw->height;
    size_t npix = (size_t)w * h;
    if (w < 8 || h < 8 || npix > GOODIX_MAX_PIXELS)
        return false;

    /* 1. Build foreground mask (0x081eb0) */
    uint8_t mask[GOODIX_MAX_PIXELS];
    memset(mask, 1, npix);
    if (raw && cali && cali->calibrated && cali->width == w && cali->height == h) {
        for (size_t i = 0; i < npix; i++) {
            int d = cali->polarity ? ((int)cali->base_img[i] - (int)raw->pixels[i])
                                   : ((int)raw->pixels[i] - (int)cali->base_img[i]);
            if (raw->pixels[i] == 0 || raw->pixels[i] >= 4095 || d < 30)
                mask[i] = 0;
        }
    }

    /* 2. Multi-scale uniform LBP texture histogram (0x096da0) */
    uint32_t hist[59];
    memset(hist, 0, sizeof(hist));
    uint32_t total_lbp = 0;
    double contrast_sum = 0.0;
    double hf_sum = 0.0;

    static const int dx[8] = {-1, 0, 1, 1, 1, 0, -1, -1};
    static const int dy[8] = {-1, -1, -1, 0, 1, 1, 1, 0};

    for (uint16_t y = 2; y < h - 2; y++) {
        for (uint16_t x = 2; x < w - 2; x++) {
            size_t idx = (size_t)y * w + x;
            if (!mask[idx]) continue;

            int center = enhanced ? (int)enhanced->pixels[idx]
                                  : (int)(raw->pixels[idx] >> 4);
            uint8_t code = 0;
            int mn = center, mx = center;
            int lap = 4 * center;
            for (int k = 0; k < 8; k++) {
                size_t nidx = (size_t)(y + dy[k]) * w + (size_t)(x + dx[k]);
                int nv = enhanced ? (int)enhanced->pixels[nidx]
                                  : (int)(raw->pixels[nidx] >> 4);
                if (nv >= center) code |= (uint8_t)(1u << k);
                if (nv < mn) mn = nv;
                if (nv > mx) mx = nv;
            }
            lap -= (enhanced ? (int)enhanced->pixels[idx - 1] : (int)(raw->pixels[idx - 1] >> 4));
            lap -= (enhanced ? (int)enhanced->pixels[idx + 1] : (int)(raw->pixels[idx + 1] >> 4));
            lap -= (enhanced ? (int)enhanced->pixels[idx - w] : (int)(raw->pixels[idx - w] >> 4));
            lap -= (enhanced ? (int)enhanced->pixels[idx + w] : (int)(raw->pixels[idx + w] >> 4));

            hist[lbp_uniform_bin(code)]++;
            contrast_sum += (double)(mx - mn);
            hf_sum += fabs((double)lap);
            total_lbp++;
        }
    }

    if (total_lbp < 64) {
        out_res->is_live = false;
        out_res->score = 0.0f;
        return true;
    }

    /* 3. Compute normalized Shannon entropy of LBP histogram + texture features */
    double entropy = 0.0;
    for (int i = 0; i < 59; i++) {
        if (hist[i] > 0) {
            double p = (double)hist[i] / (double)total_lbp;
            entropy -= p * log2(p);
        }
    }
    double non_uniform_ratio = (double)hist[58] / (double)total_lbp;
    double mean_contrast = contrast_sum / (double)total_lbp;
    double mean_hf = hf_sum / (double)total_lbp;

    /* Real skin ridges have structured LBP entropy (~2.2..5.2 bits), moderate non-uniform
     * ratio, and natural ridge contrast (not flat/constant/synthetic-binary). */
    float s_ent = (entropy >= 1.8 && entropy <= 5.5) ? 1.0f : 0.2f;
    float s_con = (float)fmin(1.0, mean_contrast / 35.0);
    float s_hf  = (mean_hf >= 4.0 && mean_hf <= 180.0) ? 1.0f : 0.3f;
    float s_nu  = (non_uniform_ratio < 0.65) ? 1.0f : 0.3f;

    float score = 0.35f * s_ent + 0.30f * s_con + 0.20f * s_hf + 0.15f * s_nu;
    out_res->lbp_entropy = (float)entropy;
    out_res->ridge_contrast = (float)mean_contrast;
    out_res->hf_energy = (float)mean_hf;
    out_res->score = score;
    out_res->is_live = (score >= 0.50f);
    return true;
}
