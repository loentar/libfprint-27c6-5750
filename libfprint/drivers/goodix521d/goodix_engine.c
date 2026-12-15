#include "goodix_engine.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define PYR_LEVELS  9
#define TPL_MAGIC_0 'G'
#define TPL_MAGIC_1 'X'
#define TPL_MAGIC_2 '5'
#define TPL_MAGIC_3 '2'
#define TPL_MAGIC_4 '1'
#define TPL_MAGIC_5 'D'
#define TPL_VERSION 2

const char *goodix_algo_version(void) {
    return GOODIX_ALGO_VERSION;
}

/* Separable 1D Gaussian blur */
static void gaussian_blur(const float *src, float *dst, int w, int h, float sigma) {
    int radius = (int)ceilf(2.5f * sigma);
    if (radius < 1) radius = 1;
    if (radius > 9) radius = 9;
    float k[19];
    float sum = 0.0f;
    for (int i = -radius; i <= radius; i++) {
        float v = expf(-(float)(i * i) / (2.0f * sigma * sigma));
        k[i + radius] = v;
        sum += v;
    }
    for (int i = 0; i <= 2 * radius; i++) k[i] /= sum;

    float tmp[GOODIX_MAX_PIXELS];
    for (int y = 0; y < h; y++) {
        const float *srow = src + (size_t)y * w;
        float *trow = tmp + (size_t)y * w;
        for (int x = 0; x < w; x++) {
            float acc = 0.0f;
            for (int i = -radius; i <= radius; i++) {
                int xx = x + i;
                if (xx < 0) xx = 0;
                if (xx >= w) xx = w - 1;
                acc += srow[xx] * k[i + radius];
            }
            trow[x] = acc;
        }
    }
    for (int y = 0; y < h; y++) {
        float *drow = dst + (size_t)y * w;
        for (int x = 0; x < w; x++) {
            float acc = 0.0f;
            for (int i = -radius; i <= radius; i++) {
                int yy = y + i;
                if (yy < 0) yy = 0;
                if (yy >= h) yy = h - 1;
                acc += tmp[(size_t)yy * w + x] * k[i + radius];
            }
            drow[x] = acc;
        }
    }
}

typedef struct {
    float x, y;
    int   scale;
    float response;
} RawKeypoint;

static int cmp_raw_kp_desc(const void *a, const void *b) {
    float ra = ((const RawKeypoint *)a)->response;
    float rb = ((const RawKeypoint *)b)->response;
    return (rb > ra) - (rb < ra);
}

static inline float sample_bilinear(const float *img, int w, int h, float x, float y) {
    if (x < 0.0f) x = 0.0f;
    if (y < 0.0f) y = 0.0f;
    if (x > (float)(w - 1)) x = (float)(w - 1);
    if (y > (float)(h - 1)) y = (float)(h - 1);
    int x0 = (int)x;
    int y0 = (int)y;
    int x1 = (x0 + 1 < w) ? x0 + 1 : x0;
    int y1 = (y0 + 1 < h) ? y0 + 1 : y0;
    float fx = x - (float)x0;
    float fy = y - (float)y0;
    float v00 = img[(size_t)y0 * w + x0];
    float v10 = img[(size_t)y0 * w + x1];
    float v01 = img[(size_t)y1 * w + x0];
    float v11 = img[(size_t)y1 * w + x1];
    return (v00 * (1.0f - fx) + v10 * fx) * (1.0f - fy) +
           (v01 * (1.0f - fx) + v11 * fx) * fy;
}

static void build_ridge_map(const GoodixImage8 *img, int8_t out_map[GOODIX_RIDGE_PIXELS]) {
    int w = img->width;
    int h = img->height;
    float buf[GOODIX_RIDGE_PIXELS];
    double sum = 0.0, sum2 = 0.0;

    for (int ry = 0; ry < GOODIX_RIDGE_H; ry++) {
        float y0 = ((float)ry * (float)h) / (float)GOODIX_RIDGE_H;
        float y1 = ((float)(ry + 1) * (float)h) / (float)GOODIX_RIDGE_H;
        int iy0 = (int)y0;
        int iy1 = (int)ceilf(y1);
        if (iy1 > h) iy1 = h;
        if (iy1 <= iy0) iy1 = iy0 + 1;
        for (int rx = 0; rx < GOODIX_RIDGE_W; rx++) {
            float x0 = ((float)rx * (float)w) / (float)GOODIX_RIDGE_W;
            float x1 = ((float)(rx + 1) * (float)w) / (float)GOODIX_RIDGE_W;
            int ix0 = (int)x0;
            int ix1 = (int)ceilf(x1);
            if (ix1 > w) ix1 = w;
            if (ix1 <= ix0) ix1 = ix0 + 1;

            float acc = 0.0f;
            int cnt = 0;
            for (int y = iy0; y < iy1; y++) {
                for (int x = ix0; x < ix1; x++) {
                    acc += (float)img->pixels[(size_t)y * w + x];
                    cnt++;
                }
            }
            float v = acc / (float)cnt;
            buf[ry * GOODIX_RIDGE_W + rx] = v;
            sum += v;
            sum2 += (double)v * v;
        }
    }

    double mean = sum / (double)GOODIX_RIDGE_PIXELS;
    double var = (sum2 / (double)GOODIX_RIDGE_PIXELS) - mean * mean;
    double sd = sqrt(var > 1.0 ? var : 1.0);

    for (int i = 0; i < GOODIX_RIDGE_PIXELS; i++) {
        double z = ((double)buf[i] - mean) / sd * 56.0;
        if (z > 127.0) z = 127.0;
        if (z < -127.0) z = -127.0;
        out_map[i] = (int8_t)(z >= 0.0 ? (z + 0.5) : (z - 0.5));
    }
}

bool goodix_extract_features(const GoodixImage8 *img, GoodixSubTemplate *out_feat) {
    if (!img || !out_feat || img->width < 16 || img->height < 16)
        return false;

    int w = img->width;
    int h = img->height;
    size_t npix = (size_t)w * h;
    if (npix > GOODIX_MAX_PIXELS)
        return false;

    memset(out_feat, 0, sizeof(*out_feat));
    out_feat->width = img->width;
    out_feat->height = img->height;
    out_feat->quality = img->quality;
    out_feat->coverage = img->coverage;
    build_ridge_map(img, out_feat->ridge_map);

    /* 1. Build 9-level Gaussian pyramid (matches getFeature r14=9 for GF5298) */
    float *pyr = (float *)malloc(sizeof(float) * PYR_LEVELS * npix);
    float *dog = (float *)malloc(sizeof(float) * (PYR_LEVELS - 1) * npix);
    if (!pyr || !dog) {
        free(pyr);
        free(dog);
        return false;
    }

    for (size_t i = 0; i < npix; i++)
        pyr[i] = (float)img->pixels[i];

    static const float sigmas[PYR_LEVELS - 1] = {
        0.85f, 1.10f, 1.40f, 1.75f, 2.15f, 2.65f, 3.25f, 3.95f
    };
    for (int s = 1; s < PYR_LEVELS; s++) {
        gaussian_blur(pyr, pyr + (size_t)s * npix, w, h, sigmas[s - 1]);
    }

    /* 2. Difference of Gaussians (DoG) */
    for (int s = 0; s < PYR_LEVELS - 1; s++) {
        const float *a = pyr + (size_t)(s + 1) * npix;
        const float *b = pyr + (size_t)s * npix;
        float *d = dog + (size_t)s * npix;
        for (size_t i = 0; i < npix; i++)
            d[i] = a[i] - b[i];
    }

    /* 3. 3D scale-space extrema detection (relaxed for 64x80 ridge geometry) */
    RawKeypoint cands[640];
    int n_cand = 0;
    const int margin = 6;
    const float dog_thresh = 2.0f;

    for (int s = 1; s < PYR_LEVELS - 2; s++) {
        const float *d_prev = dog + (size_t)(s - 1) * npix;
        const float *d_cur  = dog + (size_t)s * npix;
        const float *d_next = dog + (size_t)(s + 1) * npix;

        for (int y = margin; y < h - margin; y++) {
            for (int x = margin; x < w - margin; x++) {
                float val = d_cur[(size_t)y * w + x];
                float aval = fabsf(val);
                if (aval < dog_thresh) continue;

                bool is_max = (val > 0.0f);
                bool extremum = true;
                for (int dy = -1; dy <= 1 && extremum; dy++) {
                    for (int dx = -1; dx <= 1 && extremum; dx++) {
                        size_t nidx = (size_t)(y + dy) * w + (size_t)(x + dx);
                        if (is_max) {
                            if (d_prev[nidx] >= val || d_next[nidx] >= val) extremum = false;
                            if ((dx != 0 || dy != 0) && d_cur[nidx] >= val) extremum = false;
                        } else {
                            if (d_prev[nidx] <= val || d_next[nidx] <= val) extremum = false;
                            if ((dx != 0 || dy != 0) && d_cur[nidx] <= val) extremum = false;
                        }
                    }
                }
                if (!extremum) continue;

                float dxx = d_cur[(size_t)y * w + (x + 1)] + d_cur[(size_t)y * w + (x - 1)] - 2.0f * val;
                float dyy = d_cur[(size_t)(y + 1) * w + x] + d_cur[(size_t)(y - 1) * w + x] - 2.0f * val;
                float dxy = 0.25f * (d_cur[(size_t)(y + 1) * w + (x + 1)] - d_cur[(size_t)(y + 1) * w + (x - 1)] -
                                     d_cur[(size_t)(y - 1) * w + (x + 1)] + d_cur[(size_t)(y - 1) * w + (x - 1)]);
                float tr = dxx + dyy;
                float det = dxx * dyy - dxy * dxy;
                if (det <= 0.0f || (tr * tr) > 18.0f * det)
                    continue;

                if (n_cand < 640) {
                    cands[n_cand].x = (float)x;
                    cands[n_cand].y = (float)y;
                    cands[n_cand].scale = s;
                    cands[n_cand].response = aval;
                    n_cand++;
                }
            }
        }
    }

    /* Supplement with Harris ridge-corner points (captures bifurcations & endings) */
    const float *base_lvl = pyr + (size_t)1 * npix;
    for (int y = margin; y < h - margin && n_cand < 640; y += 2) {
        for (int x = margin; x < w - margin && n_cand < 640; x += 2) {
            float gxx = 0.0f, gyy = 0.0f, gxy = 0.0f;
            for (int dy = -2; dy <= 2; dy++) {
                for (int dx = -2; dx <= 2; dx++) {
                    int px = x + dx, py = y + dy;
                    float gx = base_lvl[(size_t)py * w + (px + 1)] - base_lvl[(size_t)py * w + (px - 1)];
                    float gy = base_lvl[(size_t)(py + 1) * w + px] - base_lvl[(size_t)(py - 1) * w + px];
                    gxx += gx * gx;
                    gyy += gy * gy;
                    gxy += gx * gy;
                }
            }
            float det = gxx * gyy - gxy * gxy;
            float tr = gxx + gyy;
            float harris = det - 0.04f * tr * tr;
            if (harris > 8e6f) {
                cands[n_cand].x = (float)x;
                cands[n_cand].y = (float)y;
                cands[n_cand].scale = 2;
                cands[n_cand].response = sqrtf(sqrtf(harris)) * 0.25f;
                n_cand++;
            }
        }
    }

    qsort(cands, (size_t)n_cand, sizeof(RawKeypoint), cmp_raw_kp_desc);

    /* Non-maximum suppression within 3px radius, up to GOODIX_MAX_KEYPOINTS (96) */
    int kept = 0;
    for (int i = 0; i < n_cand && kept < GOODIX_MAX_KEYPOINTS; i++) {
        bool too_close = false;
        for (int j = 0; j < kept; j++) {
            float ex = (float)out_feat->kp[j].x_q4 / 16.0f;
            float ey = (float)out_feat->kp[j].y_q4 / 16.0f;
            float dx = cands[i].x - ex;
            float dy = cands[i].y - ey;
            if (dx * dx + dy * dy < 9.0f) {
                too_close = true;
                break;
            }
        }
        if (too_close) continue;

        const float *lvl = pyr + (size_t)cands[i].scale * npix;
        float cx = cands[i].x;
        float cy = cands[i].y;

        /* 4. Dominant gradient orientation (36-bin histogram) */
        float hist[36];
        memset(hist, 0, sizeof(hist));
        for (int oy = -4; oy <= 4; oy++) {
            for (int ox = -4; ox <= 4; ox++) {
                int px = (int)cx + ox;
                int py = (int)cy + oy;
                if (px < 1 || px >= w - 1 || py < 1 || py >= h - 1) continue;
                float gx = lvl[(size_t)py * w + (px + 1)] - lvl[(size_t)py * w + (px - 1)];
                float gy = lvl[(size_t)(py + 1) * w + px] - lvl[(size_t)(py - 1) * w + px];
                float mag = sqrtf(gx * gx + gy * gy);
                float weight = expf(-(float)(ox * ox + oy * oy) / 12.5f);
                float ang = atan2f(gy, gx);
                if (ang < 0.0f) ang += (float)(2.0 * M_PI);
                int bin = (int)(ang * (36.0f / (float)(2.0 * M_PI))) % 36;
                hist[bin] += mag * weight;
            }
        }
        int best_bin = 0;
        for (int b = 1; b < 36; b++) {
            if (hist[b] > hist[best_bin]) best_bin = b;
        }
        float h_l = hist[(best_bin + 35) % 36];
        float h_c = hist[best_bin];
        float h_r = hist[(best_bin + 1) % 36];
        float denom = (h_l - 2.0f * h_c + h_r);
        float shift = (fabsf(denom) > 1e-5f) ? (0.5f * (h_l - h_r) / denom) : 0.0f;
        float theta = ((float)best_bin + shift + 0.5f) * ((float)(2.0 * M_PI) / 36.0f);
        while (theta < 0.0f) theta += (float)(2.0 * M_PI);
        while (theta >= (float)(2.0 * M_PI)) theta -= (float)(2.0 * M_PI);

        /* 5. Zero-mean signed 64-D rotation-invariant local descriptor */
        float desc_f[GOODIX_DESC_DIM];
        memset(desc_f, 0, sizeof(desc_f));
        float ct = cosf(theta);
        float st = sinf(theta);
        for (int cell_y = 0; cell_y < 4; cell_y++) {
            for (int cell_x = 0; cell_x < 4; cell_x++) {
                float *bins = desc_f + (cell_y * 4 + cell_x) * 4;
                for (int sy = 0; sy < 3; sy++) {
                    for (int sx = 0; sx < 3; sx++) {
                        float lx = ((float)(cell_x * 3 + sx) - 5.5f);
                        float ly = ((float)(cell_y * 3 + sy) - 5.5f);
                        float wx = cx + lx * ct - ly * st;
                        float wy = cy + lx * st + ly * ct;

                        float gx = sample_bilinear(lvl, w, h, wx + 1.0f, wy) -
                                   sample_bilinear(lvl, w, h, wx - 1.0f, wy);
                        float gy = sample_bilinear(lvl, w, h, wx, wy + 1.0f) -
                                   sample_bilinear(lvl, w, h, wx, wy - 1.0f);
                        float rgx = gx * ct + gy * st;
                        float rgy = -gx * st + gy * ct;
                        float mag = sqrtf(rgx * rgx + rgy * rgy);
                        float g_wt = expf(-(lx * lx + ly * ly) / 32.0f);
                        float rel = atan2f(rgy, rgx);
                        if (rel < 0.0f) rel += (float)(2.0 * M_PI);
                        float fbin = rel * (4.0f / (float)(2.0 * M_PI));
                        int b0 = ((int)floorf(fbin)) & 3;
                        int b1 = (b0 + 1) & 3;
                        float frac = fbin - floorf(fbin);
                        bins[b0] += mag * g_wt * (1.0f - frac);
                        bins[b1] += mag * g_wt * frac;
                    }
                }
            }
        }

        /* Clamp outliers, subtract mean (zero-mean!), then L2-normalize to signed int8 */
        float norm = 0.0f;
        for (int k = 0; k < GOODIX_DESC_DIM; k++) norm += desc_f[k] * desc_f[k];
        norm = sqrtf(norm + 1e-6f);
        float mean_d = 0.0f;
        for (int k = 0; k < GOODIX_DESC_DIM; k++) {
            float v = desc_f[k] / norm;
            if (v > 0.25f) v = 0.25f;
            desc_f[k] = v;
            mean_d += v;
        }
        mean_d /= (float)GOODIX_DESC_DIM;

        float norm2 = 0.0f;
        for (int k = 0; k < GOODIX_DESC_DIM; k++) {
            desc_f[k] -= mean_d;
            norm2 += desc_f[k] * desc_f[k];
        }
        norm2 = sqrtf(norm2 + 1e-6f);

        GoodixKeypoint *kp = &out_feat->kp[kept++];
        kp->x_q4 = (int16_t)(cx * 16.0f + 0.5f);
        kp->y_q4 = (int16_t)(cy * 16.0f + 0.5f);
        kp->scale = (uint8_t)cands[i].scale;
        kp->angle_bin = (uint8_t)((theta * 256.0f) / (float)(2.0 * M_PI));
        kp->response = (uint16_t)(cands[i].response * 16.0f > 65535.0f ? 65535.0f : cands[i].response * 16.0f);
        for (int k = 0; k < GOODIX_DESC_DIM; k++) {
            float scaled = (desc_f[k] / norm2) * 127.0f;
            int q = (int)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
            if (q > 127) q = 127;
            if (q < -127) q = -127;
            kp->desc[k] = (int8_t)q;
        }
    }

    out_feat->num_kp = (uint16_t)kept;
    free(pyr);
    free(dog);
    return true;
}

static inline int32_t desc_dot(const int8_t *a, const int8_t *b) {
    int32_t s = 0;
    for (int i = 0; i < GOODIX_DESC_DIM; i++)
        s += (int32_t)a[i] * (int32_t)b[i];
    return s;
}

static inline float angle_diff_rad(float a, float b) {
    float d = a - b;
    while (d > (float)M_PI) d -= (float)(2.0 * M_PI);
    while (d < -(float)M_PI) d += (float)(2.0 * M_PI);
    return d;
}

/* Compute exact Normalized Cross-Correlation (NCC) of 32x40 ridge maps under rigid transform
 * (tx, ty in full 64x80 pixel coordinates, dtheta in radians), plus worst-quadrant NCC. */
static float compute_aligned_ncc(const GoodixSubTemplate *probe,
                                 const GoodixSubTemplate *ref,
                                 float tx, float ty, float dtheta,
                                 uint32_t *out_overlay,
                                 float *out_min_quad_ncc) {
    float sx = (float)GOODIX_RIDGE_W / (float)(probe->width ? probe->width : 64);
    float sy = (float)GOODIX_RIDGE_H / (float)(probe->height ? probe->height : 80);
    float tx_r = tx * sx;
    float ty_r = ty * sy;
    float c = cosf(dtheta);
    float s = sinf(dtheta);

    double sa = 0.0, sb = 0.0, saa = 0.0, sbb = 0.0, sab = 0.0;
    double q_sa[4] = {0}, q_sb[4] = {0}, q_aa[4] = {0}, q_bb[4] = {0}, q_ab[4] = {0};
    int q_n[4] = {0};
    int overlap = 0;
    int total = (GOODIX_RIDGE_W - 2) * (GOODIX_RIDGE_H - 2);

    for (int y = 1; y < GOODIX_RIDGE_H - 1; y++) {
        for (int x = 1; x < GOODIX_RIDGE_W - 1; x++) {
            float rx = (float)x * c - (float)y * s + tx_r;
            float ry = (float)x * s + (float)y * c + ty_r;
            int ix = (int)floorf(rx);
            int iy = (int)floorf(ry);
            if (ix < 1 || ix >= GOODIX_RIDGE_W - 2 || iy < 1 || iy >= GOODIX_RIDGE_H - 2)
                continue;

            float fx = rx - (float)ix;
            float fy = ry - (float)iy;
            const int8_t *rm = ref->ridge_map;
            float rb = ((float)rm[iy * GOODIX_RIDGE_W + ix] * (1.0f - fx) +
                        (float)rm[iy * GOODIX_RIDGE_W + ix + 1] * fx) * (1.0f - fy) +
                       ((float)rm[(iy + 1) * GOODIX_RIDGE_W + ix] * (1.0f - fx) +
                        (float)rm[(iy + 1) * GOODIX_RIDGE_W + ix + 1] * fx) * fy;
            float pa = (float)probe->ridge_map[y * GOODIX_RIDGE_W + x];

            sa += pa;
            sb += rb;
            saa += (double)pa * pa;
            sbb += (double)rb * rb;
            sab += (double)pa * rb;
            overlap++;

            if (out_min_quad_ncc) {
                int qi = (y >= GOODIX_RIDGE_H / 2 ? 2 : 0) + (x >= GOODIX_RIDGE_W / 2 ? 1 : 0);
                q_sa[qi] += pa;
                q_sb[qi] += rb;
                q_aa[qi] += (double)pa * pa;
                q_bb[qi] += (double)rb * rb;
                q_ab[qi] += (double)pa * rb;
                q_n[qi]++;
            }
        }
    }

    uint32_t ov = total ? (uint32_t)((overlap * 100) / total) : 0;
    if (out_overlay) *out_overlay = ov;
    if (out_min_quad_ncc) *out_min_quad_ncc = 0.0f;
    /* Require >= 42% overlapping ridge area so tiny corner coincidences cannot spoof */
    if (overlap < (total * 42) / 100)
        return -1.0f;

    double n = (double)overlap;
    double cov = sab - (sa * sb) / n;
    double va  = saa - (sa * sa) / n;
    double vb  = sbb - (sb * sb) / n;
    if (va < 1e-3 || vb < 1e-3)
        return 0.0f;

    if (out_min_quad_ncc) {
        float min_q = 1.0f;
        int valid_q = 0;
        for (int qi = 0; qi < 4; qi++) {
            if (q_n[qi] >= 55) {
                double qn = (double)q_n[qi];
                double qcov = q_ab[qi] - (q_sa[qi] * q_sb[qi]) / qn;
                double qva  = q_aa[qi] - (q_sa[qi] * q_sa[qi]) / qn;
                double qvb  = q_bb[qi] - (q_sb[qi] * q_sb[qi]) / qn;
                float qncc = (qva > 1e-3 && qvb > 1e-3) ? (float)(qcov / sqrt(qva * qvb)) : 0.0f;
                if (qncc < min_q) min_q = qncc;
                valid_q++;
            }
        }
        *out_min_quad_ncc = (valid_q >= 2) ? min_q : 0.0f;
    }

    return (float)(cov / sqrt(va * vb));
}

typedef struct {
    int   ia;
    int   ib;
    float sim;
} PutativeMatch;

typedef struct {
    float    tx;
    float    ty;
    float    dtheta;
    uint32_t inliers;
    float    sim_sum;
} RigidHyp;

void goodix_match_pair(const GoodixSubTemplate *probe,
                       const GoodixSubTemplate *ref,
                       uint32_t *out_score,
                       uint32_t *out_inliers,
                       uint32_t *out_overlay) {
    if (out_score) *out_score = 0;
    if (out_inliers) *out_inliers = 0;
    if (out_overlay) *out_overlay = 0;
    if (!probe || !ref)
        return;

    /* Stage 1: Top-K (K=4) zero-mean descriptor correspondences + rigid 2D consensus */
    PutativeMatch matches[GOODIX_MAX_KEYPOINTS * 4];
    int n_match = 0;

    for (int i = 0; i < probe->num_kp; i++) {
        int top_j[4] = {-1, -1, -1, -1};
        float top_s[4] = {-2.0f, -2.0f, -2.0f, -2.0f};
        for (int j = 0; j < ref->num_kp; j++) {
            float sim = (float)desc_dot(probe->kp[i].desc, ref->kp[j].desc) / 16129.0f;
            if (sim > top_s[3]) {
                int pos = 3;
                while (pos > 0 && sim > top_s[pos - 1]) {
                    top_s[pos] = top_s[pos - 1];
                    top_j[pos] = top_j[pos - 1];
                    pos--;
                }
                top_s[pos] = sim;
                top_j[pos] = j;
            }
        }
        for (int k = 0; k < 4; k++) {
            if (top_j[k] >= 0 && top_s[k] >= 0.42f && n_match < GOODIX_MAX_KEYPOINTS * 4) {
                matches[n_match].ia = i;
                matches[n_match].ib = top_j[k];
                matches[n_match].sim = top_s[k];
                n_match++;
            }
        }
    }

    /* Keep top 8 distinct rigid hypotheses for ridge-map NCC verification */
    RigidHyp hyps[8];
    int n_hyps = 0;
    memset(hyps, 0, sizeof(hyps));

    for (int m = 0; m < n_match; m++) {
        const GoodixKeypoint *ka = &probe->kp[matches[m].ia];
        const GoodixKeypoint *kb = &ref->kp[matches[m].ib];
        float ax = (float)ka->x_q4 / 16.0f;
        float ay = (float)ka->y_q4 / 16.0f;
        float bx = (float)kb->x_q4 / 16.0f;
        float by = (float)kb->y_q4 / 16.0f;
        float aa = (float)ka->angle_bin * ((float)(2.0 * M_PI) / 256.0f);
        float ba = (float)kb->angle_bin * ((float)(2.0 * M_PI) / 256.0f);
        float dth = angle_diff_rad(ba, aa);

        if (fabsf(dth) > 1.15f)
            continue;

        float c = cosf(dth);
        float s = sinf(dth);
        float tx = bx - (ax * c - ay * s);
        float ty = by - (ax * s + ay * c);

        uint8_t used_a[GOODIX_MAX_KEYPOINTS] = {0};
        uint8_t used_b[GOODIX_MAX_KEYPOINTS] = {0};
        uint32_t inl = 0;
        float sim_sum = 0.0f;

        for (int k = 0; k < n_match; k++) {
            int ia = matches[k].ia, ib = matches[k].ib;
            if (used_a[ia] || used_b[ib]) continue;
            const GoodixKeypoint *pa = &probe->kp[ia];
            const GoodixKeypoint *pb = &ref->kp[ib];
            float pax = (float)pa->x_q4 / 16.0f;
            float pay = (float)pa->y_q4 / 16.0f;
            float pbx = (float)pb->x_q4 / 16.0f;
            float pby = (float)pb->y_q4 / 16.0f;
            float px = pax * c - pay * s + tx;
            float py = pax * s + pay * c + ty;
            float err2 = (px - pbx) * (px - pbx) + (py - pby) * (py - pby);
            if (err2 <= 20.25f) {
                float paa = (float)pa->angle_bin * ((float)(2.0 * M_PI) / 256.0f);
                float pba = (float)pb->angle_bin * ((float)(2.0 * M_PI) / 256.0f);
                if (fabsf(angle_diff_rad(angle_diff_rad(pba, paa), dth)) <= 0.55f) {
                    used_a[ia] = 1;
                    used_b[ib] = 1;
                    inl++;
                    sim_sum += matches[k].sim;
                }
            }
        }

        if (inl < 3) continue;

        /* Insert into top-8 hypotheses (deduplicating nearby transforms) */
        bool merged = false;
        for (int h = 0; h < n_hyps; h++) {
            if (fabsf(hyps[h].tx - tx) < 4.0f && fabsf(hyps[h].ty - ty) < 4.0f &&
                fabsf(angle_diff_rad(hyps[h].dtheta, dth)) < 0.18f) {
                if (inl > hyps[h].inliers || (inl == hyps[h].inliers && sim_sum > hyps[h].sim_sum)) {
                    hyps[h].tx = tx; hyps[h].ty = ty; hyps[h].dtheta = dth;
                    hyps[h].inliers = inl; hyps[h].sim_sum = sim_sum;
                }
                merged = true;
                break;
            }
        }
        if (!merged) {
            if (n_hyps < 8) {
                hyps[n_hyps++] = (RigidHyp){tx, ty, dth, inl, sim_sum};
            } else {
                int worst = 0;
                for (int h = 1; h < 8; h++)
                    if (hyps[h].inliers < hyps[worst].inliers) worst = h;
                if (inl > hyps[worst].inliers)
                    hyps[worst] = (RigidHyp){tx, ty, dth, inl, sim_sum};
            }
        }
    }

    /* Stage 2: Verify hypotheses on the 32x40 normalized ridge map via exact NCC
     * + coarse translational/small-angle fallback so even noisy touches lock on. */
    float best_ncc = -1.0f;
    uint32_t best_inl = 0;
    uint32_t best_ov = 0;
    float best_tx = 0.0f, best_ty = 0.0f, best_dth = 0.0f;

    for (int h = 0; h < n_hyps; h++) {
        uint32_t ov = 0;
        float ncc = compute_aligned_ncc(probe, ref, hyps[h].tx, hyps[h].ty, hyps[h].dtheta, &ov, NULL);
        if (ncc > best_ncc) {
            best_ncc = ncc;
            best_inl = hyps[h].inliers;
            best_ov = ov;
            best_tx = hyps[h].tx;
            best_ty = hyps[h].ty;
            best_dth = hyps[h].dtheta;
        }
    }

    /* Fast coarse rigid scan (-24..+24 deg, step 8 deg; dx,dy -18..+18 px, step 4 px)
     * in case keypoint orientation flipped 180 deg on a ridge */
    if (best_ncc < 0.42f) {
        static const float angles_deg[7] = {-24.0f, -16.0f, -8.0f, 0.0f, 8.0f, 16.0f, 24.0f};
        for (int ai = 0; ai < 7; ai++) {
            float dth = angles_deg[ai] * (float)(M_PI / 180.0);
            float c = cosf(dth), s = sinf(dth);
            float cx = 32.0f, cy = 40.0f;
            for (int dy = -20; dy <= 20; dy += 4) {
                for (int dx = -16; dx <= 16; dx += 4) {
                    /* Rotate about center (32,40) + shift (dx,dy) */
                    float tx = cx + (float)dx - (cx * c - cy * s);
                    float ty = cy + (float)dy - (cx * s + cy * c);
                    uint32_t ov = 0;
                    float ncc = compute_aligned_ncc(probe, ref, tx, ty, dth, &ov, NULL);
                    if (ncc > best_ncc) {
                        best_ncc = ncc;
                        best_ov = ov;
                        best_tx = tx;
                        best_ty = ty;
                        best_dth = dth;
                    }
                }
            }
        }
    }

    /* Local sub-pixel & angle refinement around the winning rigid transform */
    float min_quad_ncc = 0.0f;
    float peak_margin = 0.0f;
    if (best_ncc > 0.15f) {
        float base_tx = best_tx, base_ty = best_ty, base_dth = best_dth;
        for (int da = -2; da <= 2; da++) {
            float dth = base_dth + (float)da * 0.035f; /* ~2 deg step */
            for (int dy = -2; dy <= 2; dy++) {
                for (int dx = -2; dx <= 2; dx++) {
                    uint32_t ov = 0;
                    float ncc = compute_aligned_ncc(probe, ref,
                                                    base_tx + (float)dx,
                                                    base_ty + (float)dy,
                                                    dth, &ov, NULL);
                    if (ncc > best_ncc) {
                        best_ncc = ncc;
                        best_ov = ov;
                        best_tx = base_tx + (float)dx;
                        best_ty = base_ty + (float)dy;
                        best_dth = dth;
                    }
                }
            }
        }

        /* Compute worst-quadrant NCC at the refined alignment */
        best_ncc = compute_aligned_ncc(probe, ref, best_tx, best_ty, best_dth,
                                       &best_ov, &min_quad_ncc);

        /* Peak-to-sidelobe uniqueness check (1 ridge-period shift ring: ±6..±8 px).
         * Periodic parallel-stripe imposters (e.g. another finger with similar ridge pitch)
         * score almost identically 1 ridge-period away (margin ~0.00..0.06), whereas a
         * genuine finger's unique minutiae/curvature produce a sharp peak (margin 0.19..0.40). */
        float max_sidelobe = -1.0f;
        static const int ring[16][2] = {
            {-8, 0}, {-6, 0}, {6, 0}, {8, 0},
            {0, -8}, {0, -6}, {0, 6}, {0, 8},
            {-6, -6}, {-6, 6}, {6, -6}, {6, 6},
            {-8, -6}, {8, 6}, {-6, 8}, {6, -8},
        };
        for (int r = 0; r < 16; r++) {
            float sn = compute_aligned_ncc(probe, ref,
                                           best_tx + (float)ring[r][0],
                                           best_ty + (float)ring[r][1],
                                           best_dth, NULL, NULL);
            if (sn > max_sidelobe)
                max_sidelobe = sn;
        }
        peak_margin = (max_sidelobe > -0.5f) ? (best_ncc - max_sidelobe) : best_ncc;

        /* Re-count strictly consistent keypoints under refined rigid transform */
        float c = cosf(best_dth), s = sinf(best_dth);
        uint32_t ref_inl = 0;
        for (int i = 0; i < probe->num_kp; i++) {
            float pax = (float)probe->kp[i].x_q4 / 16.0f;
            float pay = (float)probe->kp[i].y_q4 / 16.0f;
            float paa = (float)probe->kp[i].angle_bin * ((float)(2.0 * M_PI) / 256.0f);
            float px = pax * c - pay * s + best_tx;
            float py = pax * s + pay * c + best_ty;
            for (int j = 0; j < ref->num_kp; j++) {
                float pbx = (float)ref->kp[j].x_q4 / 16.0f;
                float pby = (float)ref->kp[j].y_q4 / 16.0f;
                if ((px - pbx) * (px - pbx) + (py - pby) * (py - pby) <= 12.25f) {
                    float pba = (float)ref->kp[j].angle_bin * ((float)(2.0 * M_PI) / 256.0f);
                    float da = fabsf(angle_diff_rad(angle_diff_rad(pba, paa), best_dth));
                    if (da <= 0.48f) {
                        float sim = (float)desc_dot(probe->kp[i].desc, ref->kp[j].desc) / 16129.0f;
                        if (sim >= 0.52f) {
                            ref_inl++;
                            break;
                        }
                    }
                }
            }
        }
        best_inl = ref_inl;
    }

    if (best_ncc < 0.0f) best_ncc = 0.0f;

    /* Unified 0..1000 score gated by:
     *   1. Aligned ridge NCC (genuine: 0.70..0.90+, imposter: <= 0.50)
     *   2. Worst-quadrant NCC (genuine: >= 0.45 across all quadrants)
     *   3. Peak-to-sidelobe uniqueness margin (crushes periodic parallel-stripe imposters!) */
    float quad_factor = (min_quad_ncc - 0.15f) / 0.30f;
    if (quad_factor < 0.25f) quad_factor = 0.25f;
    if (quad_factor > 1.00f) quad_factor = 1.00f;

    float margin_factor = peak_margin / 0.14f;
    if (margin_factor < 0.20f) margin_factor = 0.20f;
    if (margin_factor > 1.00f) margin_factor = 1.00f;

    float score_f = (best_ncc * 900.0f + fminf((float)best_inl * 5.0f, 100.0f))
                    * quad_factor * margin_factor;
    if (best_ncc < 0.50f)
        score_f *= (best_ncc / 0.50f);
    if (score_f > 1000.0f) score_f = 1000.0f;
    if (score_f < 0.0f) score_f = 0.0f;

    if (out_score) *out_score = (uint32_t)(score_f + 0.5f);
    if (out_inliers) *out_inliers = best_inl;
    if (out_overlay) *out_overlay = best_ov;
}

bool goodix_enroll_start(GoodixEnrollSession *sess, GoodixSensorType sensor_type) {
    if (!sess) return false;
    memset(sess, 0, sizeof(*sess));
    sess->cfg = goodix_alg_config_for_sensor(sensor_type);
    sess->tpl.sensor_type = (uint8_t)sensor_type;
    sess->tpl.width = sess->cfg.width;
    sess->tpl.height = sess->cfg.height;
    sess->tpl.max_sub = (uint16_t)(sess->cfg.max_templates <= GOODIX_MAX_SUBTEMPLATES
                                   ? sess->cfg.max_templates : GOODIX_MAX_SUBTEMPLATES);
    sess->active = true;
    return true;
}

GoodixEnrollStatus goodix_enroll_add_image(GoodixEnrollSession *sess,
                                           const GoodixImage8 *img,
                                           const GoodixLivenessResult *liveness) {
    if (!sess || !sess->active || !img)
        return GOODIX_ENROLL_ERROR;

    if (sess->cfg.is_enable_liveness && liveness && !liveness->is_live)
        return GOODIX_ENROLL_SPOOF_REJECTED;

    if (img->coverage < sess->cfg.min_image_coverage)
        return GOODIX_ENROLL_LOW_COVERAGE;

    /* Allow slightly lower OCL quality (50+) when ridge map is clear */
    uint32_t min_q = (sess->cfg.min_image_quality > 50) ? 50 : sess->cfg.min_image_quality;
    if (img->quality < min_q)
        return GOODIX_ENROLL_LOW_QUALITY;

    GoodixSubTemplate feat;
    if (!goodix_extract_features(img, &feat) || feat.num_kp < 6)
        return GOODIX_ENROLL_LOW_QUALITY;

    uint32_t max_overlay = 0;
    uint32_t pre_overlay = 0;
    for (uint16_t i = 0; i < sess->tpl.num_sub; i++) {
        uint32_t sc = 0, inl = 0, ov = 0;
        goodix_match_pair(&feat, &sess->tpl.sub[i], &sc, &inl, &ov);
        if (sc >= 500) {
            if (ov > max_overlay) max_overlay = ov;
            if (i == sess->tpl.num_sub - 1) pre_overlay = ov;
        }
    }
    sess->last_overlay = max_overlay;
    sess->last_preoverlay = pre_overlay;

    /* Exact IsNeedRollback rule from GoodixEngineAdapter.dll gxlogicalgorithm.c @ 0x006cf0 */
    bool need_rollback = false;
    if (sess->tpl.num_sub > 0) {
        if (sess->tpl.num_sub < 6) {
            need_rollback = (max_overlay > sess->cfg.max_overlay_ratio);
        } else {
            need_rollback = (max_overlay > sess->cfg.max_overlay_ratio &&
                             pre_overlay > sess->cfg.max_preoverlay_ratio);
        }
    }
    if (need_rollback)
        return GOODIX_ENROLL_DUPLICATE_AREA;

    if (sess->tpl.num_sub >= sess->tpl.max_sub)
        return GOODIX_ENROLL_COMPLETED;

    sess->tpl.sub[sess->tpl.num_sub++] = feat;
    sess->used_num++;

    uint32_t target = sess->cfg.general_samples ? sess->cfg.general_samples : 12;
    uint32_t prog = (sess->used_num * 100u) / target;
    if (prog > 100u) prog = 100u;
    sess->progress = (uint16_t)prog;

    return (sess->used_num >= target) ? GOODIX_ENROLL_COMPLETED : GOODIX_ENROLL_OK;
}

bool goodix_enroll_delete_last(GoodixEnrollSession *sess) {
    if (!sess || !sess->active || sess->tpl.num_sub == 0)
        return false;
    sess->tpl.num_sub--;
    if (sess->used_num > 0) sess->used_num--;
    uint32_t target = sess->cfg.general_samples ? sess->cfg.general_samples : 12;
    sess->progress = (uint16_t)((sess->used_num * 100u) / target);
    return true;
}

bool goodix_enroll_finish(GoodixEnrollSession *sess, GoodixTemplate *out_tpl) {
    if (!sess || !sess->active)
        return false;
    if (out_tpl) *out_tpl = sess->tpl;
    sess->active = false;
    return sess->tpl.num_sub > 0;
}

bool goodix_template_study(GoodixTemplate *tpl,
                           const GoodixSubTemplate *probe_feat,
                           uint32_t match_score,
                           uint32_t overlay_ratio,
                           int32_t *out_replaced_idx) {
    if (out_replaced_idx) *out_replaced_idx = -1;
    if (!tpl || !probe_feat || probe_feat->num_kp < 8)
        return false;

    /* Only study on unmistakable high-confidence matches that add fresh ridge geometry */
    if (match_score < 680 || overlay_ratio > 80)
        return false;

    uint16_t cap = (tpl->max_sub > 0 && tpl->max_sub <= GOODIX_MAX_SUBTEMPLATES)
                   ? tpl->max_sub : GOODIX_MAX_SUBTEMPLATES;
    if (tpl->num_sub < cap) {
        int idx = (int)tpl->num_sub;
        tpl->sub[tpl->num_sub++] = *probe_feat;
        tpl->sub[idx].hit_count = 1;
        if (out_replaced_idx) *out_replaced_idx = idx;
        return true;
    }

    if (tpl->num_sub <= 4)
        return false;
    int worst = 4;
    for (int i = 5; i < (int)tpl->num_sub; i++) {
        if (tpl->sub[i].hit_count < tpl->sub[worst].hit_count)
            worst = i;
    }
    tpl->sub[worst] = *probe_feat;
    tpl->sub[worst].hit_count = 1;
    if (out_replaced_idx) *out_replaced_idx = worst;
    return true;
}

bool goodix_identify_image(const GoodixAlgConfig *cfg,
                           const GoodixImage8 *img,
                           GoodixTemplate **candidates,
                           size_t num_candidates,
                           bool allow_study,
                           GoodixIdentifyResult *out_res) {
    if (!cfg || !img || !candidates || num_candidates == 0 || !out_res)
        return false;

    memset(out_res, 0, sizeof(*out_res));
    out_res->matched_index = -1;
    out_res->matched_sub_index = -1;
    out_res->replaced_sub_index = -1;

    GoodixSubTemplate probe;
    if (!goodix_extract_features(img, &probe))
        return true;

    uint32_t best_score = 0;
    uint32_t best_top1 = 0;
    uint32_t best_inliers = 0;
    uint32_t best_overlay = 0;
    int32_t  best_cand = -1;
    int32_t  best_sub = -1;

    for (size_t c = 0; c < num_candidates; c++) {
        GoodixTemplate *tpl = candidates[c];
        if (!tpl || tpl->num_sub == 0) continue;

        uint32_t cand_top1 = 0, cand_top2 = 0;
        uint32_t cand_inl = 0, cand_ov = 0;
        int32_t cand_best_sub = -1;

        for (uint16_t s = 0; s < tpl->num_sub; s++) {
            uint32_t sc = 0, inl = 0, ov = 0;
            goodix_match_pair(&probe, &tpl->sub[s], &sc, &inl, &ov);
            if (sc > cand_top1) {
                cand_top2 = cand_top1;
                cand_top1 = sc;
                cand_inl = inl;
                cand_ov = ov;
                cand_best_sub = (int32_t)s;
            } else if (sc > cand_top2) {
                cand_top2 = sc;
            }
        }
        uint32_t agg = cand_top1 + (cand_top2 >= 280 ? (cand_top2 / 6) : 0);
        if (agg > 1000) agg = 1000;

        if (agg > best_score) {
            best_score = agg;
            best_top1 = cand_top1;
            best_inliers = cand_inl;
            best_overlay = cand_ov;
            best_cand = (int32_t)c;
            best_sub = cand_best_sub;
        }
    }

    /* Match acceptance threshold: requires strong aligned NCC + quadrant agreement + unique peak */
    if (best_cand >= 0 && best_top1 >= 550 && best_overlay >= 42 &&
        (best_inliers >= 10 || best_top1 >= 650)) {
        out_res->matched = true;
        out_res->matched_index = best_cand;
        out_res->matched_sub_index = best_sub;
        out_res->score = best_score;
        out_res->inliers = best_inliers;
        out_res->overlay_ratio = best_overlay;

        GoodixTemplate *winner = candidates[best_cand];
        if (best_sub >= 0 && best_sub < (int32_t)winner->num_sub) {
            winner->sub[best_sub].hit_count++;
        }
        if (allow_study && cfg->is_enable_study && best_top1 >= 680 && best_inliers >= 16) {
            out_res->template_updated = goodix_template_study(
                winner, &probe, best_top1, best_overlay, &out_res->replaced_sub_index);
        }
    } else {
        out_res->score = best_score;
        out_res->inliers = best_inliers;
        out_res->overlay_ratio = best_overlay;
    }

    return true;
}

/* Packed binary format (v2):
 * [magic:6 "GX521D"][ver:1=2][sensor_type:1][width:2][height:2][max_sub:2][num_sub:2] (16 bytes)
 * For each subtemplate:
 *   [quality:1][coverage:1][num_kp:2][hit_count:4] (8 bytes)
 *   [ridge_map:1280 bytes]
 *   [GoodixKeypoint * num_kp] (72 bytes each)
 * [crc32:4] */
size_t goodix_template_packed_size(const GoodixTemplate *tpl) {
    if (!tpl) return 0;
    size_t sz = 16 + 4;
    for (uint16_t i = 0; i < tpl->num_sub; i++) {
        sz += 8 + GOODIX_RIDGE_PIXELS + (size_t)tpl->sub[i].num_kp * sizeof(GoodixKeypoint);
    }
    return sz;
}

static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}
static uint16_t get_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

bool goodix_template_pack(const GoodixTemplate *tpl,
                          uint8_t *out, size_t cap, size_t *out_len) {
    if (!tpl || !out) return false;
    size_t need = goodix_template_packed_size(tpl);
    if (cap < need) return false;

    size_t off = 0;
    out[off++] = TPL_MAGIC_0;
    out[off++] = TPL_MAGIC_1;
    out[off++] = TPL_MAGIC_2;
    out[off++] = TPL_MAGIC_3;
    out[off++] = TPL_MAGIC_4;
    out[off++] = TPL_MAGIC_5;
    out[off++] = TPL_VERSION;
    out[off++] = tpl->sensor_type;
    put_u16(out + off, tpl->width);   off += 2;
    put_u16(out + off, tpl->height);  off += 2;
    put_u16(out + off, tpl->max_sub); off += 2;
    put_u16(out + off, tpl->num_sub); off += 2;

    for (uint16_t i = 0; i < tpl->num_sub; i++) {
        const GoodixSubTemplate *s = &tpl->sub[i];
        out[off++] = s->quality;
        out[off++] = s->coverage;
        put_u16(out + off, s->num_kp);    off += 2;
        put_u32(out + off, s->hit_count); off += 4;
        memcpy(out + off, s->ridge_map, GOODIX_RIDGE_PIXELS);
        off += GOODIX_RIDGE_PIXELS;
        size_t ksz = (size_t)s->num_kp * sizeof(GoodixKeypoint);
        if (ksz > 0) {
            memcpy(out + off, s->kp, ksz);
            off += ksz;
        }
    }

    uint32_t crc = goodix_crc32(out, off);
    put_u32(out + off, crc);
    off += 4;

    if (out_len) *out_len = off;
    return true;
}

bool goodix_template_unpack(const uint8_t *buf, size_t len,
                            GoodixTemplate *out_tpl) {
    if (!buf || !out_tpl || len < 20)
        return false;
    if (buf[0] != TPL_MAGIC_0 || buf[1] != TPL_MAGIC_1 || buf[2] != TPL_MAGIC_2 ||
        buf[3] != TPL_MAGIC_3 || buf[4] != TPL_MAGIC_4 || buf[5] != TPL_MAGIC_5 ||
        buf[6] != TPL_VERSION)
        return false;

    uint32_t stored_crc = get_u32(buf + len - 4);
    uint32_t calc_crc = goodix_crc32(buf, len - 4);
    if (stored_crc != calc_crc)
        return false;

    memset(out_tpl, 0, sizeof(*out_tpl));
    size_t off = 7;
    out_tpl->sensor_type = buf[off++];
    out_tpl->width   = get_u16(buf + off); off += 2;
    out_tpl->height  = get_u16(buf + off); off += 2;
    out_tpl->max_sub = get_u16(buf + off); off += 2;
    out_tpl->num_sub = get_u16(buf + off); off += 2;

    if (out_tpl->num_sub > GOODIX_MAX_SUBTEMPLATES)
        return false;

    for (uint16_t i = 0; i < out_tpl->num_sub; i++) {
        if (off + 8 + GOODIX_RIDGE_PIXELS > len - 4) return false;
        GoodixSubTemplate *s = &out_tpl->sub[i];
        s->width = out_tpl->width;
        s->height = out_tpl->height;
        s->quality = buf[off++];
        s->coverage = buf[off++];
        s->num_kp = get_u16(buf + off);    off += 2;
        s->hit_count = get_u32(buf + off); off += 4;
        memcpy(s->ridge_map, buf + off, GOODIX_RIDGE_PIXELS);
        off += GOODIX_RIDGE_PIXELS;
        if (s->num_kp > GOODIX_MAX_KEYPOINTS)
            return false;
        size_t ksz = (size_t)s->num_kp * sizeof(GoodixKeypoint);
        if (off + ksz > len - 4) return false;
        if (ksz > 0) {
            memcpy(s->kp, buf + off, ksz);
            off += ksz;
        }
    }

    return (off == len - 4);
}
