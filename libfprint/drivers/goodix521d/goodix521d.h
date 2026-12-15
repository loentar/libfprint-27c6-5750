#pragma once

#include "fpi-device.h"
#include "fpi-print.h"

#include "goodix_dac.h"
#include "goodix_engine.h"
#include "goodix_liveness.h"
#include "goodix_otp.h"
#include "goodix_preprocess.h"
#include "goodix_proto.h"
#include "goodix_quality.h"
#include "goodix_tls.h"
#include "goodix_types.h"

G_BEGIN_DECLS

#define FPI_TYPE_DEVICE_GOODIX521D (fpi_device_goodix521d_get_type ())
G_DECLARE_FINAL_TYPE (FpiDeviceGoodix521d, fpi_device_goodix521d, FPI, DEVICE_GOODIX521D, FpDevice)

G_END_DECLS
