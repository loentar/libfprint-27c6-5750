#pragma once

#include "goodix_liveness.h"
#include "goodix_preprocess.h"
#include "goodix_quality.h"
#include "goodix_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GOODIX_ALGO_VERSION     "Milan_v_3.01.09.11"
#define GOODIX_MAX_KEYPOINTS    96
#define GOODIX_DESC_DIM         64   /* 4x4 spatial cells x 4 orientation bins (zero-mean signed) */
#define GOODIX_MAX_SUBTEMPLATES 50   /* MaxTmp = 50 for GF5298 */
#define GOODIX_RIDGE_W          32   /* 2x downsampled ridge map for rigid NCC verification */
#define GOODIX_RIDGE_H          40
#define GOODIX_RIDGE_PIXELS     (GOODIX_RIDGE_W * GOODIX_RIDGE_H)

/* Local scale-space keypoint + rotation-invariant zero-mean gradient descriptor */
typedef struct {
    int16_t x_q4;                      /* x coordinate in Q12.4 fixed-point */
    int16_t y_q4;                      /* y coordinate in Q12.4 fixed-point */
    uint8_t scale;                     /* pyramid level 1..7 */
    uint8_t angle_bin;                 /* 0..255 representing 0..2*pi */
    uint16_t response;                 /* DoG strength */
    int8_t  desc[GOODIX_DESC_DIM];     /* Zero-mean L2-normalized descriptor scaled to [-127, 127] */
} GoodixKeypoint;

typedef struct {
    uint16_t       width;
    uint16_t       height;
    uint8_t        quality;
    uint8_t        coverage;
    uint16_t       num_kp;
    GoodixKeypoint kp[GOODIX_MAX_KEYPOINTS];
    int8_t         ridge_map[GOODIX_RIDGE_PIXELS]; /* 32x40 zero-mean normalized ridge image */
    uint32_t       hit_count;          /* for adaptive templateStudy replacement */
} GoodixSubTemplate;

typedef struct {
    uint8_t           sensor_type;
    uint16_t          width;
    uint16_t          height;
    uint16_t          max_sub;
    uint16_t          num_sub;
    GoodixSubTemplate sub[GOODIX_MAX_SUBTEMPLATES];
} GoodixTemplate;

/* Enrollment session state (enrolStartEx / enrolAddImage / enrolDeleteImage / enrolFinish) */
typedef enum {
    GOODIX_ENROLL_OK               = 0,
    GOODIX_ENROLL_LOW_QUALITY      = 1,
    GOODIX_ENROLL_LOW_COVERAGE     = 2,
    GOODIX_ENROLL_DUPLICATE_AREA   = 3, /* rolled back by IsNeedRollback */
    GOODIX_ENROLL_SPOOF_REJECTED   = 4,
    GOODIX_ENROLL_COMPLETED        = 5,
    GOODIX_ENROLL_ERROR            = -1,
} GoodixEnrollStatus;

typedef struct {
    GoodixAlgConfig cfg;
    GoodixTemplate  tpl;
    uint16_t        used_num;
    uint16_t        progress;          /* 0..100 */
    uint32_t        last_overlay;      /* 0..100 */
    uint32_t        last_preoverlay;   /* 0..100 */
    bool            active;
} GoodixEnrollSession;

typedef struct {
    bool     matched;
    int32_t  matched_index;            /* index in candidates array, -1 if no match */
    int32_t  matched_sub_index;        /* best matching sub-template index */
    uint32_t score;                    /* 0..1000 */
    uint32_t inliers;                  /* geometrically consistent keypoints */
    uint32_t overlay_ratio;            /* 0..100 */
    bool     template_updated;         /* true if templateStudy updated template */
    int32_t  replaced_sub_index;
} GoodixIdentifyResult;

const char *goodix_algo_version(void);

/* Feature extraction (getFeature @ 0x054fc0): 9-level Gaussian pyramid + DoG + descriptors */
bool goodix_extract_features(const GoodixImage8 *img, GoodixSubTemplate *out_feat);

/* Pairwise geometric matching between two sub-templates (identify_core @ 0x059220) */
void goodix_match_pair(const GoodixSubTemplate *probe,
                       const GoodixSubTemplate *ref,
                       uint32_t *out_score,
                       uint32_t *out_inliers,
                       uint32_t *out_overlay);

/* Enrollment API (enrolStartEx / enrolAddImage / enrolDeleteImage / enrolFinish / enrolGetTemplate) */
bool goodix_enroll_start(GoodixEnrollSession *sess, GoodixSensorType sensor_type);
GoodixEnrollStatus goodix_enroll_add_image(GoodixEnrollSession *sess,
                                           const GoodixImage8 *img,
                                           const GoodixLivenessResult *liveness);
bool goodix_enroll_delete_last(GoodixEnrollSession *sess);
bool goodix_enroll_finish(GoodixEnrollSession *sess, GoodixTemplate *out_tpl);

/* Verify / Identify API (identifyImage / templateStudy) */
bool goodix_identify_image(const GoodixAlgConfig *cfg,
                           const GoodixImage8 *img,
                           GoodixTemplate **candidates,
                           size_t num_candidates,
                           bool allow_study,
                           GoodixIdentifyResult *out_res);

/* Adaptive template learning (templateStudy @ 0x0670c0) */
bool goodix_template_study(GoodixTemplate *tpl,
                           const GoodixSubTemplate *probe_feat,
                           uint32_t match_score,
                           uint32_t overlay_ratio,
                           int32_t *out_replaced_idx);

/* Binary template serialization with CRC32 (templateGetPackedSize / templatePack / templateUnPack) */
size_t goodix_template_packed_size(const GoodixTemplate *tpl);
bool goodix_template_pack(const GoodixTemplate *tpl,
                          uint8_t *out, size_t cap, size_t *out_len);
bool goodix_template_unpack(const uint8_t *buf, size_t len,
                            GoodixTemplate *out_tpl);

#ifdef __cplusplus
}
#endif
