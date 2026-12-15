#pragma once

#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t  quality;        /* 0..100 (Structure-Tensor OCL score) */
    uint8_t  coverage;       /* 0..100 (foreground ridge area percentage) */
    uint32_t valid_blocks;
    uint32_t total_blocks;
    uint32_t mean_ocl_q16;   /* 0..65536 */
} GoodixQualityInfo;

typedef struct {
    bool     healthy;
    uint32_t stuck_low_pixels;
    uint32_t stuck_high_pixels;
    uint32_t outlier_pixels;
    float    noise_rms;
} GoodixSensorCheckResult;

/* Exact Q16 Structure-Tensor Orientation Certainty Level (OCL) quality evaluator
 * ported from GoodixEngineAdapter.dll getQuality (0x04c7f0 -> 0x0506a0 -> 0x050da0) */
bool goodix_get_quality(GoodixImage8 *img,
                        const uint8_t *fg_mask,
                        GoodixQualityInfo *out_info);

/* Hardware sensor health check ported from gx_sensorCheck (0x04c8f0 -> 0x0704e0) */
bool goodix_sensor_check(const GoodixRawFrame *raw_frame,
                         const GoodixRawFrame *base_frame,
                         GoodixSensorCheckResult *out_result);

#ifdef __cplusplus
}
#endif
