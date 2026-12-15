#pragma once

#include "goodix_preprocess.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GOODIX_LIVENESS_VERSION "LvD_v_1.01.06"

typedef struct {
    bool     is_live;
    float    score;          /* 0.0 (spoof) .. 1.0 (live) */
    float    lbp_entropy;    /* uniform LBP texture entropy */
    float    ridge_contrast; /* ridge-to-valley local dynamic range */
    float    hf_energy;      /* skin micro-texture / pore high-frequency energy */
} GoodixLivenessResult;

const char *goodix_liveness_version(void);

/* Native port of GoodixEngineAdapter.dll LivenssDetection (LvD_v_1.01.06 @ 0x082770):
 * Extracts foreground mask (0x081eb0), uniform LBP histogram (0x096da0),
 * local ridge contrast & micro-texture energy (0x0830d0), and classifies live vs spoof. */
bool goodix_liveness_detect(const GoodixRawFrame *raw,
                            const GoodixCaliData *cali,
                            const GoodixImage8 *enhanced,
                            GoodixLivenessResult *out_res);

#ifdef __cplusplus
}
#endif
