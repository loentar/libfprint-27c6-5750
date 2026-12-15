#pragma once

#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GOODIX_PREPROCESS_VERSION "Preprocess_v_1.01.01"

/* Calibration data matching GoodixEngineAdapter.dll g_calidata layout
 * (base_img, kr flat-field map, dyn_base, bad_pixel_mask, version, CRC32) */
typedef struct {
    char     version[32];
    uint16_t width;
    uint16_t height;
    uint8_t  sensor_type;
    uint8_t  chip_code;
    uint8_t  polarity;           /* 1 = finger lowers ADC (base - raw), 0 = raises */
    uint8_t  calibrated;
    uint32_t update_count;
    uint16_t base_img[GOODIX_MAX_PIXELS];
    uint16_t kr[GOODIX_MAX_PIXELS];        /* Q12 fixed-point gain (4096 = 1.0) */
    uint16_t dyn_base[GOODIX_MAX_PIXELS];
    uint8_t  bad_mask[GOODIX_MAX_PIXELS];  /* 1 = bad/stuck pixel */
    uint32_t crc32;
} GoodixCaliData;

typedef struct {
    GoodixAlgConfig cfg;
    GoodixCaliData  cali;
    int             mode;        /* 0 = normal, 1 = enroll, 2 = verify */
    bool            initialized;
} GoodixPreprocessCtx;

/* Standard CRC32 (IEEE 802.3, matches GoodixEngineAdapter.dll @ 0x083400) */
uint32_t goodix_crc32(const void *data, size_t len);

/* Initialize preprocessor for given sensor type (ppp_param_init + preprocessor_init) */
bool goodix_preprocess_init(GoodixPreprocessCtx *ctx, GoodixSensorType sensor_type);
void goodix_preprocess_exit(GoodixPreprocessCtx *ctx);
void goodix_preprocess_set_mode(GoodixPreprocessCtx *ctx, int mode);

/* Calibration data management (preprocess_init/load/save_calidata) */
void goodix_preprocess_init_calidata(GoodixPreprocessCtx *ctx);
bool goodix_preprocess_calibrate_base(GoodixPreprocessCtx *ctx,
                                      const GoodixRawFrame *empty_frame);
bool goodix_preprocess_update_kr(GoodixPreprocessCtx *ctx,
                                 const GoodixRawFrame *flat_frame);
size_t goodix_preprocess_get_calidata_len(const GoodixPreprocessCtx *ctx);
bool goodix_preprocess_save_calidata(const GoodixPreprocessCtx *ctx,
                                     uint8_t *out, size_t cap, size_t *out_len);
bool goodix_preprocess_load_calidata(GoodixPreprocessCtx *ctx,
                                     const uint8_t *buf, size_t len);

/* Run full Preprocess_v_1.01.01 pipeline:
 * 12-bit raw frame -> base/Kr flat-field calibration -> bad-pixel repair ->
 * foreground mask -> contrast normalization & ridge enhancement -> GoodixImage8 */
bool goodix_preprocess_frame(GoodixPreprocessCtx *ctx,
                             const GoodixRawFrame *raw,
                             GoodixImage8 *out_img,
                             uint8_t *out_fg_mask);

#ifdef __cplusplus
}
#endif
