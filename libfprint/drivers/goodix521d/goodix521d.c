/*
 * Goodix 27c6:521d / 27c6:501d Native Linux libfprint Driver
 *
 * Clean-room native Linux port of the Windows Goodix WBDI + GoodixEngineAdapter
 * stack (Wbdi.dll + GoodixEngineAdapter.dll v3.0.21.280):
 *  - Geneva GM168SEC USB framing + TLS 1.2 PSK (OpenSSL)
 *  - Milan HUHV (GF5298, 64x80) 64-byte OTP CRC8 verification & 256-byte config patch
 *  - FDT hardware finger detect + Dynamic DAC Adjustment (dacAdjust_version_00.00.06)
 *  - Broken pixel check (v1.3.4) + Preprocess_v_1.01.01 + getQuality (Q16 OCL)
 *  - LvD_v_1.01.06 liveness detection
 *  - Milan_v_3.01.09.11 multi-scale DoG/descriptor + rigid 2D RANSAC matcher,
 *    multi-subtemplate enrollment with IsNeedRollback, adaptive templateStudy,
 *    and CRC32 binary templates stored in FPI_PRINT_RAW.
 */

#define FP_COMPONENT "goodix521d"

#include "drivers_api.h"
#include "goodix521d.h"

#include <string.h>

#define GOODIX521D_ENROLL_STAGES 12
#define GOODIX521D_USB_TIMEOUT   3000

struct _FpiDeviceGoodix521d
{
  FpDevice             parent;

  char                 firmware_version[64];
  uint16_t             chip_id;
  GoodixSensorType     sensor_type;
  uint16_t             width;
  uint16_t             height;
  uint8_t              psk_hash[32];
  gboolean             psk_hash_valid;
  GoodixOtpInfo        otp;
  uint8_t              active_cfg[GOODIX_521D_CFG_LEN];
  uint8_t              fdt_base[GOODIX_521D_FDT_LEN];
  gboolean             fdt_base_valid;

  GoodixTlsServer     *tls;
  GoodixPreprocessCtx *pp;
  GoodixDacAdjustCtx   dac;
  GoodixAlgConfig      alg_cfg;
  GoodixRawFrame      *base_frame;
  gboolean             base_frame_valid;
  gboolean             sensor_calibrated;
  gboolean             dac_tuned;
  uint8_t              tuned_dac[4];
  gboolean             await_lift;
};

G_DEFINE_TYPE (FpiDeviceGoodix521d, fpi_device_goodix521d, FP_TYPE_DEVICE)

/* ---------- GUsb synchronous helpers (invoked inside GTask worker thread) ---------- */

static gboolean
usb_write_pack (FpiDeviceGoodix521d *self,
                const uint8_t       *pack,
                size_t               len,
                GCancellable        *cancellable,
                GError             **error)
{
  GUsbDevice *usb = fpi_device_get_usb_device (FP_DEVICE (self));
  size_t off = 0;
  while (off < len)
    {
      uint8_t pkt[GOODIX_USB_PACKET_SIZE] = { 0 };
      size_t chunk = (len - off > 64) ? 64 : (len - off);
      gsize actual = 0;

      memcpy (pkt, pack + off, chunk);
      if (!g_usb_device_bulk_transfer (usb,
                                       GOODIX_USB_EP_OUT,
                                       pkt,
                                       GOODIX_USB_PACKET_SIZE,
                                       &actual,
                                       GOODIX521D_USB_TIMEOUT,
                                       cancellable,
                                       error))
        return FALSE;

      off += chunk;
    }

  return TRUE;
}

static gboolean
usb_read_pack (FpiDeviceGoodix521d *self,
               uint8_t             *out_flags,
               uint8_t             *out_body,
               size_t               body_cap,
               size_t              *out_body_len,
               guint                timeout_ms,
               GCancellable        *cancellable,
               GError             **error)
{
  GUsbDevice *usb = fpi_device_get_usb_device (FP_DEVICE (self));
  gint64 deadline = g_get_monotonic_time () + (gint64) timeout_ms * 1000;
  gboolean have_hdr = FALSE;
  uint8_t flags = 0;
  uint16_t expected_len = 0;
  size_t collected = 0;

  while (g_get_monotonic_time () < deadline)
    {
      uint8_t pkt[4096];
      gsize actual = 0;
      g_autoptr(GError) local_err = NULL;
      gint64 rem_ms = (deadline - g_get_monotonic_time ()) / 1000;
      guint step_ms = (guint) CLAMP (rem_ms, 50, 400);

      if (g_cancellable_is_cancelled (cancellable))
        {
          g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                               "Operation was cancelled");
          return FALSE;
        }

      if (!g_usb_device_bulk_transfer (usb,
                                       GOODIX_USB_EP_IN,
                                       pkt,
                                       sizeof (pkt),
                                       &actual,
                                       step_ms,
                                       cancellable,
                                       &local_err))
        {
          if (g_error_matches (local_err, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
            continue;
          g_propagate_error (error, g_steal_pointer (&local_err));
          return FALSE;
        }

      if (actual == 0)
        continue;

      if (!have_hdr)
        {
          if (actual < 4)
            continue;
          uint8_t csum = (uint8_t) ((pkt[0] + pkt[1] + pkt[2]) & 0xFF);
          if (csum != pkt[3])
            continue;
          flags = pkt[0];
          expected_len = (uint16_t) pkt[1] | ((uint16_t) pkt[2] << 8);
          if (expected_len > body_cap)
            {
              g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Oversized Geneva packet (%u bytes)", expected_len);
              return FALSE;
            }
          have_hdr = TRUE;
          size_t avail = actual - 4;
          size_t take = MIN (avail, (size_t) expected_len);
          if (take > 0)
            memcpy (out_body, pkt + 4, take);
          collected = take;
        }
      else
        {
          size_t need = expected_len - collected;
          size_t take = MIN (actual, need);
          if (take > 0)
            memcpy (out_body + collected, pkt, take);
          collected += take;
        }

      if (have_hdr && collected >= expected_len)
        {
          if (out_flags) *out_flags = flags;
          if (out_body_len) *out_body_len = expected_len;
          return TRUE;
        }
    }

  g_set_error_literal (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT,
                       "Timed out waiting for Goodix 521d packet");
  return FALSE;
}

static int
usb_send_cmd (FpiDeviceGoodix521d *self,
              uint8_t              cmd,
              const uint8_t       *payload,
              size_t               payload_len,
              uint8_t              expect_cmd,
              uint8_t             *resp_buf,
              size_t               resp_cap,
              guint                timeout_ms,
              GCancellable        *cancellable,
              GError             **error)
{
  uint8_t proto[1024];
  uint8_t pack[1032];
  size_t plen = goodix521d_encode_protocol (cmd, payload, payload_len, TRUE, proto, sizeof (proto));
  size_t klen = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, proto, plen, pack, sizeof (pack));

  if (plen == 0 || klen == 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Failed to encode Geneva command");
      return -1;
    }

  if (!usb_write_pack (self, pack, klen, cancellable, error))
    return -1;

  if (expect_cmd == 0xFF)
    return 0;

  g_autofree uint8_t *rx = g_malloc (16384);
  gint64 deadline = g_get_monotonic_time () + (gint64) timeout_ms * 1000;

  while (g_get_monotonic_time () < deadline)
    {
      uint8_t flags = 0;
      size_t blen = 0;
      gint64 rem_ms = (deadline - g_get_monotonic_time ()) / 1000;
      if (rem_ms < 50) rem_ms = 50;

      if (!usb_read_pack (self, &flags, rx, 16384, &blen, (guint) rem_ms, cancellable, error))
        return -1;

      uint8_t seen_cmd = 0;
      const uint8_t *seen_pay = NULL;
      size_t seen_len = 0;
      if (!goodix521d_decode_protocol (rx, blen, &seen_cmd, &seen_pay, &seen_len))
        continue;
      if (seen_cmd == GOODIX_CMD_ACK)
        continue;
      if (seen_cmd == expect_cmd)
        {
          if (resp_buf && resp_cap > 0)
            memcpy (resp_buf, seen_pay, MIN (seen_len, resp_cap));
          return (int) seen_len;
        }
    }

  g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
               "Timed out waiting for reply to cmd 0x%02x", cmd);
  return -1;
}

static gboolean
usb_run_tls_handshake (FpiDeviceGoodix521d *self,
                       const uint8_t        psk[32],
                       GCancellable        *cancellable,
                       GError             **error)
{
  g_clear_pointer (&self->tls, goodix_tls_server_free);
  self->tls = goodix_tls_server_new (psk, 32);
  if (!self->tls)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                           "Failed to create OpenSSL TLS-PSK server");
      return FALSE;
    }

  uint8_t proto[16], pack[32];
  uint8_t zero2[2] = { 0x00, 0x00 };
  size_t plen = goodix521d_encode_protocol (GOODIX_CMD_REQUEST_TLS, zero2, sizeof (zero2),
                                            TRUE, proto, sizeof (proto));
  size_t klen = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, proto, plen, pack, sizeof (pack));
  if (!usb_write_pack (self, pack, klen, cancellable, error))
    return FALSE;

  g_autofree uint8_t *rx = g_malloc (16384);
  uint8_t out_tls[4096];
  uint8_t out_pack[4120];
  gint64 deadline = g_get_monotonic_time () + 5000000;

  while (g_get_monotonic_time () < deadline && !goodix_tls_is_established (self->tls))
    {
      uint8_t flags = 0;
      size_t blen = 0;
      if (!usb_read_pack (self, &flags, rx, 16384, &blen, 4000, cancellable, error))
        return FALSE;
      if ((flags & GOODIX_FLAGS_TRANSPORT_MASK) != GOODIX_FLAGS_TLS_HANDSHAKE)
        continue;

      if (!goodix_tls_feed_input (self->tls, rx, blen))
        {
          g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                               "TLS input BIO feed failed");
          return FALSE;
        }

      int st = goodix_tls_step_handshake (self->tls);
      if (st < 0)
        {
          g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                               "TLS-PSK handshake failed");
          return FALSE;
        }

      size_t out_len = goodix_tls_drain_output (self->tls, out_tls, sizeof (out_tls));
      if (out_len > 0)
        {
          size_t pk = goodix521d_encode_pack (GOODIX_FLAGS_TLS_HANDSHAKE, out_tls, out_len,
                                          out_pack, sizeof (out_pack));
          if (!usb_write_pack (self, out_pack, pk, cancellable, error))
            return FALSE;
        }
    }

  if (!goodix_tls_is_established (self->tls))
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "TLS-PSK handshake timed out");
      return FALSE;
    }

  return TRUE;
}

static gboolean
usb_post_tls_init (FpiDeviceGoodix521d *self,
                   GCancellable        *cancellable,
                   GError             **error)
{
  uint8_t zero2[2] = { 0x00, 0x00 };
  uint8_t drv[2] = { 0x01, 0x00 };
  uint8_t resp[32];

  if (usb_send_cmd (self, GOODIX_CMD_TLS_ESTABLISHED, zero2, sizeof (zero2),
                    GOODIX_CMD_TLS_ESTABLISHED, resp, sizeof (resp),
                    2000, cancellable, NULL) < 0)
    fp_dbg ("Goodix: TLS established notify (0xD4) not acknowledged");

  if (usb_send_cmd (self, GOODIX_CMD_SET_DRV_STATE, drv, sizeof (drv),
                    GOODIX_CMD_SET_DRV_STATE, NULL, 0,
                    2000, cancellable, NULL) < 0)
    fp_dbg ("Goodix: set_drv_state (0xC4) failed");

  (void) error;
  return TRUE;
}

static void
goodix521d_log_psk_hash (const uint8_t hash[32], gboolean as_warning)
{
  gchar hex[65];

  for (int i = 0; i < 32; i++)
    g_snprintf (hex + i * 2, 3, "%02x", hash[i]);
  hex[64] = '\0';
  if (as_warning)
    fp_warn ("Goodix PSK slot hash: %s", hex);
  else
    fp_dbg ("Goodix PSK slot hash: %s", hex);
}

static gboolean
goodix521d_psk_needs_provision (FpiDeviceGoodix521d *self)
{
  if (!self->psk_hash_valid)
    return TRUE;
  if (memcmp (self->psk_hash, goodix_pmk_hash_10034, 32) == 0)
    return FALSE;
  if (memcmp (self->psk_hash, goodix_pmk_hash_10019, 32) == 0)
    return FALSE;
  return TRUE;
}

static gboolean
goodix521d_refresh_psk_hash (FpiDeviceGoodix521d *self,
                               GCancellable        *cancellable)
{
  uint8_t psk_req[16];
  uint8_t resp[256];
  int n;

  goodix_build_psk_read_payload (GOODIX_PSK_READ_FLAGS, 32, 0, psk_req, sizeof (psk_req));
  n = usb_send_cmd (self, GOODIX_CMD_PRESET_PSK_READ, psk_req, 16,
                    GOODIX_CMD_PRESET_PSK_READ, resp, sizeof (resp),
                    3000, cancellable, NULL);
  if (n >= 41 && resp[0] == 0x00)
    {
      memcpy (self->psk_hash, resp + 9, 32);
      self->psk_hash_valid = TRUE;
      return TRUE;
    }
  self->psk_hash_valid = FALSE;
  return FALSE;
}

static gboolean
goodix521d_write_community_psk (FpiDeviceGoodix521d *self,
                                  GCancellable        *cancellable,
                                  GError             **error)
{
  static const struct { uint32_t off; uint32_t len; } slices[] = {
    { 0, 114 },
    { 114, 18 },
  };
  uint8_t payload[140];
  uint8_t resp[64];

  for (guint s = 0; s < G_N_ELEMENTS (slices); s++)
    {
      size_t plen = goodix_build_psk_write_slice_payload (payload, sizeof (payload),
                                                          slices[s].off, slices[s].len);
      int n;

      if (plen == 0)
        {
          g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                               "Failed to build PSK write payload");
          return FALSE;
        }

      n = usb_send_cmd (self, GOODIX_CMD_PRESET_PSK_WRITE, payload, plen,
                        GOODIX_CMD_PRESET_PSK_WRITE, resp, sizeof (resp),
                        3000, cancellable, error);
      if (n < 1 || resp[0] != 0x00)
        {
          if (n >= 1)
            fp_warn ("Goodix: PRESET_PSK_WRITE slice %u status 0x%02x", s, resp[0]);
          g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_NOT_SUPPORTED,
                       "PSK write rejected in APP firmware (factory Windows PSK). "
                       "One-time IAP provision: scripts/provision-goodix5750-psk.sh");
          return FALSE;
        }
    }

  return TRUE;
}

/* Pick TLS PSK from the slot hash when possible; never trust firmware string alone. */
static guint
goodix521d_psk_candidates (FpiDeviceGoodix521d *self,
                           const uint8_t       *out_candidates[2])
{
  if (self->psk_hash_valid)
    {
      goodix521d_log_psk_hash (self->psk_hash, FALSE);
      if (memcmp (self->psk_hash, goodix_pmk_hash_10034, 32) == 0)
        {
          out_candidates[0] = goodix_psk_10034;
          return 1;
        }
      if (memcmp (self->psk_hash, goodix_pmk_hash_10019, 32) == 0)
        {
          out_candidates[0] = goodix_psk_zero;
          return 1;
        }
      goodix521d_log_psk_hash (self->psk_hash, TRUE);
      fp_warn ("Goodix: unknown factory PSK on %s",
               self->firmware_version);
    }
  else
    {
      fp_warn ("Goodix: could not read PSK slot on %s",
               self->firmware_version);
    }

  out_candidates[0] = goodix_psk_zero;
  out_candidates[1] = goodix_psk_10034;
  return 2;
}

static gboolean
usb_establish_tls (FpiDeviceGoodix521d *self,
                     GCancellable        *cancellable,
                     GError             **error)
{
  const uint8_t *candidates[2];
  guint n_candidates = goodix521d_psk_candidates (self, candidates);
  g_autoptr(GError) last_error = NULL;

  for (guint i = 0; i < n_candidates; i++)
    {
      if (i > 0)
        {
          uint8_t rst[2] = { 0x05, 0x14 };
          uint8_t resp[256];
          usb_send_cmd (self, GOODIX_CMD_RESET, rst, 2, GOODIX_CMD_RESET,
                        resp, sizeof (resp), 2000, cancellable, NULL);
          g_usleep (G_USEC_PER_SEC / 50);
        }

      g_clear_error (&last_error);
      if (usb_run_tls_handshake (self, candidates[i], cancellable, &last_error))
        return TRUE;

      fp_dbg ("Goodix TLS attempt %u/%u failed: %s",
              i + 1, n_candidates, last_error ? last_error->message : "?");
    }

  if (last_error)
    g_propagate_error (error, g_steal_pointer (&last_error));
  else
    g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                         "TLS-PSK handshake failed (no matching PSK)");
  return FALSE;
}

static gboolean
usb_write_reg (FpiDeviceGoodix521d *self,
               uint16_t             addr,
               uint16_t             val,
               GCancellable        *cancellable,
               GError             **error)
{
  uint8_t payload[5] = {
    0x00,
    (uint8_t) (addr & 0xFF), (uint8_t) (addr >> 8),
    (uint8_t) (val & 0xFF),  (uint8_t) (val >> 8),
  };
  uint8_t proto[16], pack[24];
  size_t plen = goodix521d_encode_protocol (GOODIX_CMD_WRITE_SENSOR_REG, payload, 5, TRUE,
                                            proto, sizeof (proto));
  size_t klen = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, proto, plen, pack, sizeof (pack));
  if (!usb_write_pack (self, pack, klen, cancellable, error))
    return FALSE;

  uint8_t rx[256];
  uint8_t flags = 0;
  size_t blen = 0;
  usb_read_pack (self, &flags, rx, sizeof (rx), &blen, 1000, cancellable, NULL);
  return TRUE;
}

static gboolean
usb_capture_payload (FpiDeviceGoodix521d *self,
                     const uint8_t        payload[10],
                     uint16_t             reg_022c,
                     GoodixRawFrame      *out_frame,
                     GCancellable        *cancellable,
                     GError             **error)
{
  uint8_t proto[32], pack[40];

  if (reg_022c != 0xFFFF &&
      !usb_write_reg (self, 0x022C, reg_022c, cancellable, error))
    return FALSE;

  size_t plen = goodix521d_encode_protocol (GOODIX_CMD_MCU_GET_IMAGE, payload, 10,
                                            TRUE, proto, sizeof (proto));
  size_t klen = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, proto, plen, pack, sizeof (pack));

  if (!usb_write_pack (self, pack, klen, cancellable, error))
    return FALSE;

  g_autofree uint8_t *rx = g_malloc (16384);
  g_autofree uint8_t *plain = g_malloc (16384);
  size_t plain_len = 0;
  gint64 deadline = g_get_monotonic_time () + 4000000;

  while (g_get_monotonic_time () < deadline)
    {
      uint8_t flags = 0;
      size_t blen = 0;
      if (!usb_read_pack (self, &flags, rx, 16384, &blen, 3000, cancellable, error))
        return FALSE;

      if (flags == GOODIX_FLAGS_MSG_PROTOCOL)
        continue;

      if (flags == GOODIX_FLAGS_TLS_APP_DATA || flags == GOODIX_FLAGS_TLS_HANDSHAKE)
        {
          const uint8_t *tls_rec = rx;
          size_t tls_len = blen;
          if (flags == GOODIX_FLAGS_TLS_APP_DATA)
            {
              if (blen <= 9)
                continue;
              tls_rec = rx + 9;
              tls_len = blen - 9;
            }
          if (!goodix_tls_feed_input (self->tls, tls_rec, tls_len))
            {
              g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                   "TLS app data feed failed");
              return FALSE;
            }
          int r = goodix_tls_read_app (self->tls, plain + plain_len, 16384 - plain_len);
          if (r < 0)
            {
              g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                   "TLS decrypt failed");
              return FALSE;
            }
          plain_len += (size_t) r;

          if (goodix_decode_raw_frame (plain, plain_len, self->width, self->height, out_frame))
            {
              static gboolean logged_plain;
              if (!logged_plain && plain_len >= 4)
                {
                  fp_dbg ("Goodix521d: plain n=%zu head=%02x%02x%02x%02x tail=%02x%02x%02x%02x",
                           plain_len,
                           plain[0], plain[1], plain[2], plain[3],
                           plain[plain_len - 4], plain[plain_len - 3],
                           plain[plain_len - 2], plain[plain_len - 1]);
                  logged_plain = TRUE;
                }
              return TRUE;
            }
        }
    }

  g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                       "Timed out waiting for encrypted image frame");
  return FALSE;
}

static gboolean
usb_capture_521d (FpiDeviceGoodix521d *self,
                  int                  dac_delta,
                  GoodixRawFrame      *out_frame,
                  GCancellable        *cancellable,
                  GError             **error)
{
  gboolean is_10034 = (strstr (self->firmware_version, "10034") != NULL);
  uint8_t payload[10];

  /* APP_10019 on this sensor returns a 7684-byte black frame for 0x45 and 0x01
   * until finger-detect has fired. 0x43 at reg 0x0305 is the command that
   * produced ADC data. A tuned level replaces the OTP guess. */
  if (self->dac_tuned)
    {
      uint8_t lo[4];
      for (int i = 0; i < 4; i++)
        {
          int v = (int) self->tuned_dac[i] + dac_delta;
          if (v < 0) v = 0;
          if (v > 0xFF) v = 0xFF;
          lo[i] = (uint8_t) v;
        }
      payload[0] = 0x43;
      payload[1] = 0x03;
      for (int i = 0; i < 4; i++)
        {
          payload[2 + i * 2]     = lo[i];
          payload[2 + i * 2 + 1] = 0x00;
        }
      return usb_capture_payload (self, payload, 0x0305, out_frame, cancellable, error);
    }
  goodix_build_521d_image_payload (&self->otp, FALSE, dac_delta, payload);
  return usb_capture_payload (self, payload, is_10034 ? 0x030A : 0x0305,
                              out_frame, cancellable, error);
}

#define GOODIX521D_FINGER_WAIT_MS 120000
#define GOODIX_FDT_DOWN_LEN       39

static int
usb_cmd_ack_only (FpiDeviceGoodix521d *self,
                  uint8_t              cmd,
                  const uint8_t       *payload,
                  size_t               payload_len,
                  const char          *what,
                  GCancellable        *cancellable)
{
  uint8_t proto[512];
  uint8_t pack[520];
  uint8_t rx[512];
  uint8_t flags = 0;
  size_t blen = 0;
  g_autoptr(GError) err = NULL;
  size_t plen = goodix521d_encode_protocol (cmd, payload, payload_len, TRUE,
                                            proto, sizeof (proto));
  size_t klen = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, proto, plen,
                                        pack, sizeof (pack));

  if (plen == 0 || klen == 0 ||
      !usb_write_pack (self, pack, klen, cancellable, &err))
    {
      fp_warn ("Goodix521d: %s write failed: %s", what,
               err ? err->message : "encode");
      return -1;
    }

  if (!usb_read_pack (self, &flags, rx, sizeof (rx), &blen, 1500, cancellable, &err))
    {
      fp_warn ("Goodix521d: %s: no reply (%s)", what,
               err ? err->message : "timeout");
      return -1;
    }

  uint8_t seen = 0;
  const uint8_t *pay = NULL;
  size_t slen = 0;
  if (!goodix521d_decode_protocol (rx, blen, &seen, &pay, &slen))
    {
      fp_warn ("Goodix521d: %s: undecodable reply flags=0x%02x len=%zu",
               what, flags, blen);
      return 0;
    }
  if (seen == GOODIX_CMD_ACK)
    {
      uint8_t acked = (pay && slen > 0) ? pay[0] : 0;
      uint8_t ack_flags = (pay && slen > 1) ? pay[1] : 0;
      /* bit0 set means a valid ack. 0x01 is the normal accept on this firmware. */
      if (acked != cmd || (ack_flags & 0x01) == 0)
        fp_warn ("Goodix521d: %s ack cmd=0x%02x flags=0x%02x", what, acked, ack_flags);
    }
  else if (seen != cmd)
    fp_warn ("Goodix521d: %s: reply cmd=0x%02x len=%zu", what, seen, slen);
  return (int) seen;
}

/* NLM17 keeps FDT bytes at 0x21 and DAC at 0x1A. WBR344. does not:
 * those offsets are 00 56 bd 42 and 00 00 bd ab, and a 0x00 DAC blacks the ADC.
 * WBR's non-zero run is bd ab ac aa at 0x2D. FDT thresholds stay the template. */
static void
goodix521d_otp_channels (FpiDeviceGoodix521d *self, uint8_t fdt[4], uint8_t dac[4])
{
  const GoodixOtpInfo *otp = self ? &self->otp : NULL;

  fdt[0] = 0x27; fdt[1] = 0x21; fdt[2] = 0x27; fdt[3] = 0x23;
  dac[0] = 0xa7; dac[1] = 0xa1; dac[2] = 0xa7; dac[3] = 0xa3;
  if (self && self->dac_tuned)
    {
      memcpy (dac, self->tuned_dac, 4);
      return;
    }
  if (!otp || otp->raw_len <= 0x30)
    return;
  if (otp->raw[0] == 'W')
    {
      dac[0] = otp->raw[0x2D];
      dac[1] = otp->raw[0x2E];
      dac[2] = otp->raw[0x2F];
      dac[3] = otp->raw[0x30];
      return;
    }
  if (otp->raw[0x21] && otp->raw[0x29] && otp->raw[0x2A] && otp->raw[0x2B])
    {
      fdt[0] = otp->raw[0x21];
      fdt[1] = otp->raw[0x29];
      fdt[2] = otp->raw[0x2A];
      fdt[3] = otp->raw[0x2B];
    }
  if (otp->raw[0x1A] && otp->raw[0x2C] && otp->raw[0x2D] && otp->raw[0x2E])
    {
      dac[0] = otp->raw[0x1A];
      dac[1] = otp->raw[0x2C];
      dac[2] = otp->raw[0x2D];
      dac[3] = otp->raw[0x2E];
    }
}

static void
goodix521d_put_pairs (uint8_t *dst, const uint8_t lo[4], uint8_t hi)
{
  for (int i = 0; i < 4; i++)
    {
      dst[i * 2]     = lo[i];
      dst[i * 2 + 1] = hi;
    }
}

/* driver_52xd sequence immediately before the blocking finger wait. */
static void
usb_prepare_finger_detect (FpiDeviceGoodix521d *self,
                           GCancellable        *cancellable)
{
  static const uint8_t pov[40] = {
    0x04, 0x0f, 0x8d, 0x8d, 0x86, 0x86, 0x97, 0x97,
    0x8f, 0x8f, 0x9b, 0x9b, 0x92, 0x92, 0x96, 0x96,
    0x8c, 0x8c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x08, 0x03, 0xa7, 0x00, 0xa1, 0x00,
    0xa7, 0x00, 0xa3, 0x00, 0x0a, 0x02, 0x05, 0x03,
  };
  static const uint8_t mode_off[27] = {
    0x0d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01,
    0x23, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00,
  };
  static const uint8_t mode_on[27] = {
    0x0d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01,
    0x23, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01,
  };
  static const uint8_t sleep_p[2] = { 0x01, 0x00 };
  static const uint8_t q_on[3] = { 0x01, 0x01, 0x01 };
  static const uint8_t q_off[3] = { 0x00, 0x00, 0x00 };
  uint8_t fdt[40];
  uint8_t ch_fdt[4], ch_dac[4];
  uint8_t mode_off_b[27], mode_on_b[27], pov_b[40];

  goodix521d_otp_channels (self, ch_fdt, ch_dac);
  memcpy (mode_off_b, mode_off, sizeof (mode_off_b));
  memcpy (mode_on_b, mode_on, sizeof (mode_on_b));
  memcpy (pov_b, pov, sizeof (pov_b));
  goodix521d_put_pairs (mode_off_b + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (mode_on_b + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (pov_b + 30, ch_dac, 0x00);
  fp_dbg ("Goodix521d: sensor cal fdt=%02x%02x%02x%02x dac=%02x%02x%02x%02x",
           ch_fdt[0], ch_fdt[1], ch_fdt[2], ch_fdt[3],
           ch_dac[0], ch_dac[1], ch_dac[2], ch_dac[3]);

  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode_off_b, 27,
                    "fdt-mode off", cancellable);
  usb_send_cmd (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode_on_b, 27,
                GOODIX_CMD_MCU_SWITCH_FDT_MODE, NULL, 0,
                2000, cancellable, NULL);

  usb_cmd_ack_only (self, GOODIX_CMD_SET_POV_CONFIG, pov_b, sizeof (pov_b),
                    "pov", cancellable);
  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SLEEP, sleep_p, 2, "sleep", cancellable);
  usb_cmd_ack_only (self, GOODIX_CMD_QUERY_MCU_STATE, q_on, 3, "query on", cancellable);

  goodix_build_521d_fdt_down_payload (&self->otp, FALSE, fdt);
  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_DOWN, fdt, GOODIX_FDT_DOWN_LEN,
                    "fdt arm", cancellable);
  goodix_build_521d_fdt_down_payload (&self->otp, TRUE, fdt);
  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_DOWN, fdt, GOODIX_FDT_DOWN_LEN,
                    "fdt preset", cancellable);

  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SLEEP, sleep_p, 2, "sleep2", cancellable);
  usb_cmd_ack_only (self, GOODIX_CMD_QUERY_MCU_STATE, q_off, 3, "query off", cancellable);
  usb_cmd_ack_only (self, GOODIX_CMD_QUERY_MCU_STATE, q_on, 3, "query on2", cancellable);

  goodix_build_521d_fdt_down_payload (&self->otp, FALSE, fdt);
  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_DOWN, fdt, GOODIX_FDT_DOWN_LEN,
                    "fdt arm2", cancellable);

  fp_dbg ("Goodix521d: finger detect armed");
}

static int
usb_wait_fdt_irq (FpiDeviceGoodix521d *self,
                  uint8_t             *resp,
                  size_t               resp_cap,
                  guint                timeout_ms,
                  GCancellable        *cancellable,
                  GError             **error)
{
  uint8_t fdt[40];
  uint8_t proto[128];
  uint8_t pack[160];
  g_autofree uint8_t *rx = g_malloc (1024);
  gboolean logged = FALSE;
  gint64 deadline;

  goodix_build_521d_fdt_down_payload (&self->otp, TRUE, fdt);
  size_t plen = goodix521d_encode_protocol (GOODIX_CMD_MCU_SWITCH_FDT_DOWN, fdt,
                                            GOODIX_FDT_DOWN_LEN, TRUE,
                                            proto, sizeof (proto));
  size_t klen = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, proto, plen,
                                        pack, sizeof (pack));
  if (plen == 0 || klen == 0 ||
      !usb_write_pack (self, pack, klen, cancellable, error))
    return -1;

  deadline = g_get_monotonic_time () + (gint64) timeout_ms * 1000;
  while (g_get_monotonic_time () < deadline)
    {
      uint8_t flags = 0;
      size_t blen = 0;
      uint8_t seen = 0;
      const uint8_t *pay = NULL;
      size_t slen = 0;
      gint64 rem;

      {
        g_autoptr(GError) err = NULL;
        rem = (deadline - g_get_monotonic_time ()) / 1000;
        if (rem < 50)
          rem = 50;
        if (!usb_read_pack (self, &flags, rx, 1024, &blen, (guint) rem,
                            cancellable, &err))
          {
            if (err && g_error_matches (err, G_IO_ERROR, G_IO_ERROR_CANCELLED))
              g_propagate_error (error, g_steal_pointer (&err));
            else
              g_set_error_literal (error, G_USB_DEVICE_ERROR,
                                   G_USB_DEVICE_ERROR_TIMED_OUT,
                                   "touch irq timeout");
            return -1;
          }
      }

      if (!goodix521d_decode_protocol (rx, blen, &seen, &pay, &slen))
        {
          if (!logged)
            {
              fp_dbg ("Goodix521d: undecodable packet during touch wait flags=0x%02x len=%zu",
                       flags, blen);
              logged = TRUE;
            }
          continue;
        }
      if (seen == GOODIX_CMD_ACK)
        continue;
      if (seen == GOODIX_CMD_MCU_SWITCH_FDT_DOWN)
        {
          if (resp && resp_cap > 0 && pay && slen > 0)
            memcpy (resp, pay, MIN (slen, resp_cap));
          return (int) slen;
        }
      if (!logged)
        {
          fp_dbg ("Goodix521d: while waiting for touch, sensor sent cmd=0x%02x len=%zu",
                   seen, slen);
          logged = TRUE;
        }
    }

  g_set_error_literal (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT,
                       "touch irq timeout");
  return -1;
}

static void
goodix521d_log_capture (const char *tag, gboolean got, const GoodixRawFrame *frame)
{
  GoodixFrameStats st;

  if (!got)
    {
      fp_warn ("Goodix521d: %s capture failed", tag);
      return;
    }
  goodix_frame_stats (frame, &st);
  fp_dbg ("Goodix521d: %s mean=%u min=%u high=%u empty=%d",
           tag, st.mean, st.min_val, st.high_pixels,
           goodix_frame_is_empty (frame, NULL));
}

/* Images and register writes that driver_52xd runs before finger detect. */
static void
usb_calibrate_sensor (FpiDeviceGoodix521d *self, GCancellable *cancellable)
{
  static const uint8_t mode0_off[27] = {
    0x0d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01, 0x23, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  static const uint8_t mode0_on[27] = {
    0x0d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01, 0x23, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
  };
  static const uint8_t mode8_off[27] = {
    0x8d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01, 0x23, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  static const uint8_t mode8_on[27] = {
    0x8d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01, 0x23, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
  };
  static const uint8_t drv[2] = { 0x01, 0x00 };
  static const uint8_t zero2[2] = { 0x00, 0x00 };
  uint8_t resp[32];
  uint8_t ch_fdt[4], ch_dac[4];
  uint8_t mode0_off_b[27], mode0_on_b[27], mode8_off_b[27], mode8_on_b[27];
  uint8_t img_fdt[10] = { 0x43, 0x03 };
  uint8_t img_dac[10] = { 0x43, 0x03 };
  GoodixRawFrame frame;
  g_autoptr(GError) err = NULL;
  int n;

  goodix521d_otp_channels (self, ch_fdt, ch_dac);
  memcpy (mode0_off_b, mode0_off, 27);
  memcpy (mode0_on_b, mode0_on, 27);
  memcpy (mode8_off_b, mode8_off, 27);
  memcpy (mode8_on_b, mode8_on, 27);
  goodix521d_put_pairs (mode0_off_b + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (mode0_on_b + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (mode8_off_b + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (mode8_on_b + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (img_fdt + 2, ch_fdt, 0x01);
  goodix521d_put_pairs (img_dac + 2, ch_dac, 0x00);

  n = usb_send_cmd (self, GOODIX_CMD_UPLOAD_CONFIG, self->active_cfg, GOODIX_521D_CFG_LEN,
                    GOODIX_CMD_UPLOAD_CONFIG, resp, sizeof (resp),
                    3000, cancellable, &err);
  if (n < 0)
    fp_warn ("Goodix521d: calibration config upload failed: %s",
             err ? err->message : "no reply");
  else
    fp_dbg ("Goodix521d: calibration config upload n=%d status=0x%02x",
             n, (n > 0) ? resp[0] : 0);
  usb_cmd_ack_only (self, GOODIX_CMD_SET_DRV_STATE, drv, sizeof (drv),
                    "cal drv", cancellable);
  usb_cmd_ack_only (self, GOODIX_CMD_TLS_ESTABLISHED, zero2, sizeof (zero2),
                    "tls established", cancellable);

  /* The only non-zero frame this sensor has produced was 0x43 at reg 0x0305
   * with raw[26]+6 / raw[26] / raw[45]+6 / raw[45] (06 00 00 00 c3 00 bd 00),
   * before the FDT calibration sequence. */
  {
    static const uint8_t old_pay[10] = {
      0x43, 0x03, 0x06, 0x00, 0x00, 0x00, 0xc3, 0x00, 0xbd, 0x00,
    };
    n = usb_capture_payload (self, old_pay, 0x0305, &frame, cancellable, NULL);
    goodix521d_log_capture ("probe-old", n, &frame);
  }

  /* probe-old is half the pixels at 4095 and half at 0: DAC 0 clips low,
   * DAC 0xbd clips high. Sweep one level on all four banks. */
  {
    static const uint8_t levels[] = {
      0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
    };
    int best_dist = 100000;
    uint8_t best = 0;
    gboolean found = FALSE;

    for (guint i = 0; i < G_N_ELEMENTS (levels); i++)
      {
        uint8_t pay[10] = { 0x43, 0x03 };
        uint8_t lo[4] = { levels[i], levels[i], levels[i], levels[i] };
        GoodixFrameStats st;

        goodix521d_put_pairs (pay + 2, lo, 0x00);
        n = usb_capture_payload (self, pay, 0x0305, &frame, cancellable, NULL);
        if (!n)
          {
            fp_dbg ("Goodix521d: sweep %02x capture failed", levels[i]);
            continue;
          }
        goodix_frame_stats (&frame, &st);
        fp_dbg ("Goodix521d: sweep %02x mean=%u min=%u max=%u high=%u",
                 levels[i], st.mean, st.min_val, st.max_val, st.high_pixels);
        if (st.mean >= 600 && st.mean <= 3000 && st.min_val > 0 &&
            st.high_pixels < 1700)
          {
            int dist = (int) st.mean - 1600;
            if (dist < 0) dist = -dist;
            if (dist < best_dist)
              {
                best_dist = dist;
                best = levels[i];
                found = TRUE;
              }
          }
      }
    if (found)
      {
        self->dac_tuned = TRUE;
        self->tuned_dac[0] = self->tuned_dac[1] = best;
        self->tuned_dac[2] = self->tuned_dac[3] = best;
        memcpy (ch_dac, self->tuned_dac, 4);
        goodix521d_put_pairs (img_dac + 2, ch_dac, 0x00);
        fp_dbg ("Goodix521d: tuned dac=%02x", best);
      }
  }

  n = usb_send_cmd (self, GOODIX_CMD_MCU_GET_POV_IMAGE, zero2, sizeof (zero2),
                    GOODIX_CMD_MCU_GET_POV_IMAGE, resp, sizeof (resp),
                    3000, cancellable, NULL);
  fp_dbg ("Goodix521d: pov image n=%d status=0x%02x", n, (n > 0) ? resp[0] : 0);

  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode0_off_b, 27,
                    "cal fdt0 off", cancellable);
  usb_send_cmd (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode0_on_b, 27,
                GOODIX_CMD_MCU_SWITCH_FDT_MODE, NULL, 0, 2000, cancellable, NULL);

  usb_write_reg (self, 0x022C, 0x030A, cancellable, NULL);
  n = usb_capture_payload (self, img_fdt, 0xFFFF, &frame, cancellable, NULL);
  goodix521d_log_capture ("clear-fdt", n, &frame);

  usb_write_reg (self, 0x022C, 0x020A, cancellable, NULL);
  usb_write_reg (self, 0x022C, 0x030A, cancellable, NULL);
  n = usb_capture_payload (self, img_dac, 0xFFFF, &frame, cancellable, NULL);
  goodix521d_log_capture ("clear-dac", n, &frame);

  usb_write_reg (self, 0x022C, 0x020A, cancellable, NULL);
  usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode8_off_b, 27,
                    "cal fdt8 off", cancellable);
  usb_send_cmd (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode8_on_b, 27,
                GOODIX_CMD_MCU_SWITCH_FDT_MODE, NULL, 0, 2000, cancellable, NULL);

  usb_write_reg (self, 0x022C, 0x030A, cancellable, NULL);
  n = usb_capture_payload (self, img_dac, 0xFFFF, &frame, cancellable, NULL);
  goodix521d_log_capture ("clear-dac2", n, &frame);
  usb_write_reg (self, 0x022C, 0x020A, cancellable, NULL);
}

static void
goodix521d_log_hex (const char *tag, const uint8_t *buf, int n)
{
  char hex[192];
  int pos = 0;

  if (n < 0)
    n = 0;
  if (n > 64)
    n = 64;
  for (int i = 0; i < n && pos < (int) sizeof (hex) - 3; i++)
    pos += g_snprintf (hex + pos, sizeof (hex) - pos, "%02x", buf[i]);
  hex[pos] = '\0';
  fp_dbg ("Goodix521d: %s %s", tag, hex);
}

static gboolean
usb_wait_and_capture_finger (FpiDeviceGoodix521d *self,
                             FpDevice            *dev,
                             GoodixRawFrame      *out_frame,
                             GCancellable        *cancellable,
                             GError             **error)
{
  uint8_t fdt_resp[64];
  uint8_t baseline[64];
  int baseline_n = -1;
  gboolean armed = FALSE;
  gint64 deadline = g_get_monotonic_time () + (gint64) GOODIX521D_FINGER_WAIT_MS * 1000;
  gint64 next_log = 0;

  fpi_device_report_finger_status_changes (dev,
                                           FP_FINGER_STATUS_NEEDED,
                                           FP_FINGER_STATUS_NONE);

  if (!self->sensor_calibrated)
    {
      usb_calibrate_sensor (self, cancellable);
      self->sensor_calibrated = TRUE;
    }

  while (!g_cancellable_is_cancelled (cancellable) &&
         g_get_monotonic_time () < deadline)
    {
      static const uint8_t mode_cap_off[27] = {
        0x0d, 0x01, 0x27, 0x01, 0x21, 0x01, 0x27, 0x01,
        0x23, 0x01, 0x8d, 0x8d, 0x86, 0x86, 0x97, 0x97,
        0x8f, 0x8f, 0x9b, 0x9b, 0x92, 0x92, 0x96, 0x96,
        0x8c, 0x8c, 0x00,
      };
      uint8_t ch_fdt[4], ch_dac[4];
      uint8_t mode_cap_b[27];
      uint8_t mode_cap_on[27];
      uint8_t img45[10] = { 0x45, 0x03 };
      uint8_t img43[10] = { 0x43, 0x03 };
      g_autoptr(GError) fdt_err = NULL;
      gint64 rem_ms;
      guint wait_ms;
      int n;
      GoodixRawFrame first;
      GoodixFrameStats fst;
      gboolean got;
      gboolean same;

      if (self->dac_tuned)
        {
          uint8_t pay[10] = { 0x43, 0x03 };
          GoodixRawFrame cur;
          GoodixFrameStats st;
          size_t npix = (size_t) self->width * self->height;
          guint changed = 0;

          goodix521d_put_pairs (pay + 2, self->tuned_dac, 0x00);
          if (!usb_capture_payload (self, pay, 0x0305, &cur, cancellable, NULL))
            {
              if (g_get_monotonic_time () >= next_log)
                {
                  fp_warn ("Goodix521d: image poll failed");
                  next_log = g_get_monotonic_time () + 2 * G_USEC_PER_SEC;
                }
              g_usleep (200000);
              continue;
            }
          goodix_frame_stats (&cur, &st);
          if (!self->base_frame)
            self->base_frame = g_new0 (GoodixRawFrame, 1);
          if (!self->base_frame_valid)
            {
              *self->base_frame = cur;
              self->base_frame_valid = TRUE;
              fp_dbg ("Goodix521d: baseline mean=%u min=%u max=%u",
                       st.mean, st.min_val, st.max_val);
              continue;
            }
          for (size_t i = 0; i < npix && i < GOODIX_MAX_PIXELS; i++)
            {
              int d = (int) cur.pixels[i] - (int) self->base_frame->pixels[i];
              if (d < 0)
                d = -d;
              if (d > 180)
                changed++;
            }
          if (self->await_lift)
            {
              /* Empty platen stays near mean 2100. A press is mean 500..1100.
               * Pixel distance to the first baseline drifts after a few
               * captures and then never crosses 5%, so the loop waited
               * forever without a log line. */
              gboolean lifted = st.mean >= 1600 ||
                                (npix > 0 && changed * 100 < npix * 5);
              if (lifted)
                {
                  self->await_lift = FALSE;
                  *self->base_frame = cur;
                  fp_dbg ("Goodix521d: finger lifted mean=%u", st.mean);
                }
              else if (g_get_monotonic_time () >= next_log)
                {
                  fp_dbg ("Goodix521d: waiting for lift mean=%u changed=%u%%",
                           st.mean, npix ? (guint) (changed * 100 / npix) : 0);
                  next_log = g_get_monotonic_time () + 2 * G_USEC_PER_SEC;
                }
              g_usleep (200000);
              continue;
            }
          if (npix > 0 && changed * 100 >= npix * 12)
            {
              fp_dbg ("Goodix521d: finger image mean=%u min=%u max=%u changed=%u%%",
                       st.mean, st.min_val, st.max_val,
                       (guint) (changed * 100 / npix));
              fpi_device_report_finger_status_changes (dev,
                                                       FP_FINGER_STATUS_PRESENT,
                                                       FP_FINGER_STATUS_NEEDED);
              self->await_lift = TRUE;
              *out_frame = cur;
              return TRUE;
            }
          if (g_get_monotonic_time () >= next_log)
            {
              fp_dbg ("Goodix521d: waiting mean=%u changed=%u%%",
                       st.mean, npix ? (guint) (changed * 100 / npix) : 0);
              next_log = g_get_monotonic_time () + 2 * G_USEC_PER_SEC;
            }
          g_usleep (200000);
          continue;
        }

      if (!armed)
        {
          usb_prepare_finger_detect (self, cancellable);
          armed = TRUE;
        }

      rem_ms = (deadline - g_get_monotonic_time ()) / 1000;
      wait_ms = (guint) CLAMP (rem_ms, 500, 15000);
      n = usb_wait_fdt_irq (self, fdt_resp, sizeof (fdt_resp), wait_ms,
                            cancellable, &fdt_err);
      if (n < 0)
        {
          if (fdt_err &&
              !g_error_matches (fdt_err, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT) &&
              !g_error_matches (fdt_err, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO))
            {
              g_propagate_error (error, g_steal_pointer (&fdt_err));
              return FALSE;
            }
          if (g_get_monotonic_time () >= next_log)
            {
              fp_dbg ("Goodix521d: place and hold a finger (touch irq not seen yet)");
              next_log = g_get_monotonic_time () + 5 * G_USEC_PER_SEC;
            }
          continue;
        }

      if (n > (int) sizeof (fdt_resp))
        n = (int) sizeof (fdt_resp);
      same = (baseline_n == n && memcmp (baseline, fdt_resp, (size_t) n) == 0);
      if (baseline_n < 0 || same)
        {
          if (baseline_n < 0)
            {
              memcpy (baseline, fdt_resp, (size_t) n);
              baseline_n = n;
              goodix521d_log_hex ("finger report while idle", fdt_resp, n);
              fp_dbg ("Goodix521d: hold a finger — the report above must change");
            }
          else if (g_get_monotonic_time () >= next_log)
            {
              fp_dbg ("Goodix521d: finger report unchanged");
              next_log = g_get_monotonic_time () + 5 * G_USEC_PER_SEC;
            }
          g_usleep (250000);
          continue;
        }

      goodix521d_log_hex ("finger report changed", fdt_resp, n);
      memcpy (baseline, fdt_resp, (size_t) n);
      baseline_n = n;

      goodix521d_otp_channels (self, ch_fdt, ch_dac);
      memcpy (mode_cap_b, mode_cap_off, 27);
      memcpy (mode_cap_on, goodix_521d_fdt_mode_payload, 27);
      goodix521d_put_pairs (mode_cap_b + 2, ch_fdt, 0x01);
      goodix521d_put_pairs (mode_cap_on + 2, ch_fdt, 0x01);
      goodix521d_put_pairs (img45 + 2, ch_dac, 0x00);
      goodix521d_put_pairs (img43 + 2, ch_dac, 0x00);

      usb_cmd_ack_only (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode_cap_b, 27,
                        "fdt-mode capture off", cancellable);
      usb_send_cmd (self, GOODIX_CMD_MCU_SWITCH_FDT_MODE, mode_cap_on, 27,
                    GOODIX_CMD_MCU_SWITCH_FDT_MODE, NULL, 0,
                    2000, cancellable, NULL);

      got = usb_capture_payload (self, img45, 0x0305, &first, cancellable, NULL);
      if (got)
        {
          goodix_frame_stats (&first, &fst);
          fp_dbg ("Goodix521d: scan after touch cmd=45 mean=%u min=%u high=%u empty=%d",
                   fst.mean, fst.min_val, fst.high_pixels,
                   goodix_frame_is_empty (&first, NULL));
        }
      if (!got || goodix_frame_is_empty (&first, NULL))
        {
          GoodixRawFrame alt;
          if (usb_capture_payload (self, img43, 0x0305, &alt, cancellable, NULL))
            {
              GoodixFrameStats ast;
              goodix_frame_stats (&alt, &ast);
              fp_dbg ("Goodix521d: scan after touch cmd=43 mean=%u min=%u high=%u empty=%d",
                       ast.mean, ast.min_val, ast.high_pixels,
                       goodix_frame_is_empty (&alt, NULL));
              if (!got || goodix_frame_is_empty (&first, NULL))
                {
                  first = alt;
                  got = TRUE;
                }
            }
        }
      if (!got || goodix_frame_is_empty (&first, NULL))
        {
          fp_dbg ("Goodix521d: report changed, image still empty");
          continue;
        }

      /* 5. Dynamic DAC Adjustment: take second frame if over/under-exposed */
      if (goodix_dac_adjust_step (&self->dac, &first))
        {
          int delta2 = (int) self->dac.dac_h_dynamic - (int) self->dac.dac_h_otp;
          GoodixRawFrame second;
          if (usb_capture_521d (self, delta2, &second, cancellable, NULL) &&
              !goodix_frame_is_empty (&second, NULL))
            {
              fpi_device_report_finger_status_changes (dev,
                                                       FP_FINGER_STATUS_PRESENT,
                                                       FP_FINGER_STATUS_NEEDED);
              *out_frame = second;
              return TRUE;
            }
        }

      fpi_device_report_finger_status_changes (dev,
                                               FP_FINGER_STATUS_PRESENT,
                                               FP_FINGER_STATUS_NEEDED);
      *out_frame = first;
      return TRUE;
    }

  if (g_cancellable_is_cancelled (cancellable))
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Operation was cancelled");
  else
    g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID,
                         "Timed out waiting for finger on sensor");
  return FALSE;
}

static void
usb_wait_finger_up (FpiDeviceGoodix521d *self, GCancellable *cancellable)
{
  for (int i = 0; i < 30 && !g_cancellable_is_cancelled (cancellable); i++)
    {
      GoodixRawFrame probe;
      g_usleep (120000);
      if (usb_capture_521d (self, 0, &probe, cancellable, NULL) &&
          goodix_frame_is_empty (&probe, NULL))
        return;
    }
}

/* ---------- Main-loop progress/completion dispatch helpers ---------- */

typedef struct
{
  FpDevice *device;
  gint      stage;
  FpPrint  *print;
  GError   *error;
} EnrollProgressMsg;

static gboolean
dispatch_enroll_progress (gpointer user_data)
{
  EnrollProgressMsg *m = user_data;
  fpi_device_enroll_progress (m->device, m->stage, m->print, m->error);
  g_object_unref (m->device);
  g_clear_object (&m->print);
  g_free (m);
  return G_SOURCE_REMOVE;
}

static void
post_enroll_progress (FpDevice *device, gint stage, FpPrint *print, GError *error)
{
  EnrollProgressMsg *m = g_new0 (EnrollProgressMsg, 1);
  m->device = g_object_ref (device);
  m->stage = stage;
  m->print = print ? g_object_ref (print) : NULL;
  m->error = error;
  g_idle_add (dispatch_enroll_progress, m);
}

/* ---------- FpDevice lifecycle: open / close ---------- */

static void
open_thread_func (GTask        *task,
                  gpointer      source_object,
                  gpointer      task_data,
                  GCancellable *cancellable)
{
  FpiDeviceGoodix521d *self = FPI_DEVICE_GOODIX521D (source_object);
  GUsbDevice *usb = fpi_device_get_usb_device (FP_DEVICE (self));
  GError *error = NULL;
  uint8_t resp[256];
  uint8_t zero4[4] = { 0 };
  uint8_t zero2[2] = { 0 };

  (void) task_data;

  if (!g_usb_device_claim_interface (usb, GOODIX_USB_INTERFACE, 0, &error))
    {
      g_task_return_error (task, error);
      return;
    }

  /* 1. NOP wake-up (checksum=false per Wbdi.dll / goodix.c, drain any ACK) */
  {
    uint8_t nop_proto[16], nop_pack[24], drain_buf[64];
    gsize actual = 0;
    size_t np = goodix521d_encode_protocol (GOODIX_CMD_NOP, zero4, 4, FALSE,
                                            nop_proto, sizeof (nop_proto));
    size_t nk = goodix521d_encode_pack (GOODIX_FLAGS_MSG_PROTOCOL, nop_proto, np,
                                        nop_pack, sizeof (nop_pack));
    usb_write_pack (self, nop_pack, nk, cancellable, NULL);
    g_usb_device_bulk_transfer (usb, GOODIX_USB_EP_IN, drain_buf, sizeof (drain_buf),
                                &actual, 80, cancellable, NULL);
  }

  /* 2. Query firmware version */
  int n = usb_send_cmd (self, GOODIX_CMD_FIRMWARE_VERSION, zero2, 2,
                        GOODIX_CMD_FIRMWARE_VERSION, resp, sizeof (resp) - 1,
                        3000, cancellable, &error);
  if (n <= 0)
    {
      g_usb_device_release_interface (usb, GOODIX_USB_INTERFACE, 0, NULL);
      g_task_return_error (task, error);
      return;
    }
  resp[n] = '\0';
  g_strlcpy (self->firmware_version, (const char *) resp, sizeof (self->firmware_version));
  fp_dbg ("Goodix 521d firmware: %s", self->firmware_version);

  /* 3. Read PSK slot hash (0xBB020001) */
  uint8_t psk_req[16];
  goodix_build_psk_read_payload (GOODIX_PSK_READ_FLAGS, 32, 0, psk_req, sizeof (psk_req));
  n = usb_send_cmd (self, GOODIX_CMD_PRESET_PSK_READ, psk_req, 16,
                    GOODIX_CMD_PRESET_PSK_READ, resp, sizeof (resp), 3000, cancellable, NULL);
  if (n >= 41 && resp[0] == 0x00)
    {
      memcpy (self->psk_hash, resp + 9, 32);
      self->psk_hash_valid = TRUE;
    }

  if (goodix521d_psk_needs_provision (self))
    {
      g_autoptr(GError) psk_err = NULL;

      fp_warn ("Goodix: writing Linux community PSK (Windows Hello may require re-pair)");
      if (goodix521d_write_community_psk (self, cancellable, &psk_err))
        {
          if (goodix521d_refresh_psk_hash (self, cancellable))
            {
              goodix521d_log_psk_hash (self->psk_hash, TRUE);
              if (memcmp (self->psk_hash, goodix_pmk_hash_10019, 32) == 0)
                fp_warn ("Goodix: community PSK active (use zero TLS key)");
              else if (goodix521d_psk_needs_provision (self))
                fp_warn ("Goodix: PSK hash unchanged after write; sensor may lock PSK in APP firmware");
            }
        }
      else if (psk_err)
        {
          fp_warn ("Goodix: community PSK write failed: %s", psk_err->message);
        }
    }

  /* 4. Soft reset sensor */
  uint8_t rst[2] = { 0x05, 0x14 };
  usb_send_cmd (self, GOODIX_CMD_RESET, rst, 2, GOODIX_CMD_RESET, resp, sizeof (resp),
                2000, cancellable, NULL);
  self->sensor_calibrated = FALSE;
  self->dac_tuned = FALSE;
  self->await_lift = FALSE;
  self->base_frame_valid = FALSE;

  /* driver_52xd reads the sensor id before OTP. 0x00a5 / 0x00a6 means the die answered. */
  {
    uint8_t rd[4] = { 0x00, 0x00, 0x00, 0x04 };
    int rn = usb_send_cmd (self, GOODIX_CMD_READ_SENSOR_REG, rd, sizeof (rd),
                           GOODIX_CMD_READ_SENSOR_REG, resp, sizeof (resp),
                           2000, cancellable, NULL);
    fp_dbg ("Goodix521d: chip id n=%d %02x%02x%02x%02x",
             rn,
             (rn > 0) ? resp[0] : 0, (rn > 1) ? resp[1] : 0,
             (rn > 2) ? resp[2] : 0, (rn > 3) ? resp[3] : 0);
  }

  /* 5. Read 64-byte OTP. Magic on this unit is "WBR344.", not the NLM layout. */
  uint8_t otp_req[2] = { 0x40, 0x00 };
  n = usb_send_cmd (self, GOODIX_CMD_READ_OTP, otp_req, 2,
                    GOODIX_CMD_READ_OTP, resp, sizeof (resp), 3000, cancellable, NULL);
  if (n >= 8)
    {
      goodix521d_log_hex ("otp", resp, n);
    }
  if (n >= 64)
    {
      goodix_otp_parse_huhv (resp, (size_t) n, &self->otp);
      fp_dbg ("Goodix521d: otp valid=%d tcode=0x%x dach0=0x%03x",
               self->otp.valid, self->otp.tcode, self->otp.dac_h[0]);
    }

  /* Config upload and image capture happen in the dump order, after TLS.
   * Uploading the DLL config or grabbing a 0x43 frame here leaves later
   * calibration frames black and finger-detect returning status 0xff. */
  goodix_build_gf5298_config (&self->otp, self->active_cfg);

  /* 7. Establish OpenSSL TLS 1.2 PSK session */
  if (goodix521d_psk_needs_provision (self))
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_NOT_SUPPORTED,
                   "No Linux TLS key for factory PSK (hash in journal). "
                   "Run: sudo systemctl stop fprintd && "
                   "./scripts/provision-goodix5750-psk.sh");
      g_usb_device_release_interface (usb, GOODIX_USB_INTERFACE, 0, NULL);
      g_task_return_error (task, error);
      return;
    }

  if (!usb_establish_tls (self, cancellable, &error))
    {
      g_usb_device_release_interface (usb, GOODIX_USB_INTERFACE, 0, NULL);
      g_task_return_error (task, error);
      return;
    }

  /* driver_52xd does not send 0xD4 and does not capture during connect. */

  /* 8. Initialize Preprocessor. The base frame comes from calibration. */
  self->sensor_type = GOODIX_SENSOR_GF5298_MILAN_HUHV;
  self->width = GOODIX_521D_WIDTH;
  self->height = GOODIX_521D_HEIGHT;
  self->alg_cfg = goodix_alg_config_for_sensor (self->sensor_type);
  self->alg_cfg.general_samples = GOODIX521D_ENROLL_STAGES;

  if (!self->pp)
    self->pp = g_new0 (GoodixPreprocessCtx, 1);
  if (!self->base_frame)
    self->base_frame = g_new0 (GoodixRawFrame, 1);

  goodix_preprocess_init (self->pp, self->sensor_type);
  goodix_dac_adjust_init (&self->dac, (uint32_t) self->sensor_type,
                          self->otp.tx_hv_flag ? 1 : 2,
                          self->width, self->height,
                          self->otp.tcode, self->otp.dac_h[0]);

  fp_dbg ("Goodix521d: device open OK (%s, OTP valid=%d, dach0=0x%03x)",
           self->firmware_version, self->otp.valid,
           self->otp.dac_h[0] ? self->otp.dac_h[0] : 0x100u);

  g_task_return_boolean (task, TRUE);
}

static void
open_done_cb (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  GError *error = NULL;
  (void) user_data;

  g_task_propagate_boolean (G_TASK (res), &error);
  fpi_device_open_complete (dev, error);
}

static void
goodix521d_open (FpDevice *device)
{
  g_autoptr(GTask) task = g_task_new (device, fpi_device_get_cancellable (device),
                                      open_done_cb, NULL);
  g_task_run_in_thread (task, open_thread_func);
}

static void
goodix521d_close (FpDevice *device)
{
  FpiDeviceGoodix521d *self = FPI_DEVICE_GOODIX521D (device);
  GUsbDevice *usb = fpi_device_get_usb_device (device);
  GError *error = NULL;
  uint8_t idle_p[2] = { 20, 0 };

  usb_send_cmd (self, GOODIX_CMD_MCU_IDLE, idle_p, 2, GOODIX_CMD_MCU_IDLE, NULL, 0,
                500, NULL, NULL);
  g_clear_pointer (&self->tls, goodix_tls_server_free);
  if (self->pp)
    {
      goodix_preprocess_exit (self->pp);
      g_clear_pointer (&self->pp, g_free);
    }
  g_clear_pointer (&self->base_frame, g_free);
  self->fdt_base_valid = FALSE;
  self->base_frame_valid = FALSE;

  g_usb_device_release_interface (usb, GOODIX_USB_INTERFACE, 0, &error);
  fpi_device_close_complete (device, error);
}

/* ---------- Enrollment (FpDevice enroll -> FPI_PRINT_RAW Goodix packed template) ---------- */

typedef struct
{
  FpPrint *template_print;
} EnrollTaskData;

static void
enroll_task_data_free (EnrollTaskData *d)
{
  g_clear_object (&d->template_print);
  g_free (d);
}

static void
enroll_thread_func (GTask        *task,
                    gpointer      source_object,
                    gpointer      task_data,
                    GCancellable *cancellable)
{
  FpiDeviceGoodix521d *self = FPI_DEVICE_GOODIX521D (source_object);
  FpDevice *dev = FP_DEVICE (self);
  EnrollTaskData *td = task_data;
  GError *error = NULL;

  fp_dbg ("Goodix521d: enroll started");

  GoodixEnrollSession sess;
  goodix_enroll_start (&sess, self->sensor_type);
  sess.cfg.general_samples = GOODIX521D_ENROLL_STAGES;

  while (!g_cancellable_is_cancelled (cancellable))
    {
      GoodixRawFrame raw;
      if (!usb_wait_and_capture_finger (self, dev, &raw, cancellable, &error))
        {
          g_task_return_error (task, error);
          return;
        }

      GoodixImage8 img;
      uint8_t fg_mask[GOODIX_MAX_PIXELS];
      goodix_preprocess_frame (self->pp, &raw, &img, fg_mask);

      GoodixFrameStats raw_st;
      goodix_frame_stats (&raw, &raw_st);
      uint32_t span = (raw_st.max_val > raw_st.min_val)
                      ? (uint32_t) (raw_st.max_val - raw_st.min_val) : 0;

      GoodixQualityInfo qi;
      goodix_get_quality (&img, fg_mask, &qi);

      /* get_quality() replaces coverage with a ridge-block ratio. Saturated
       * GF5298 presses often fall under 25% even when the raw frame has contrast. */
      if (img.coverage < sess.cfg.min_image_coverage &&
          span >= 600 && raw_st.mean >= 200 && raw_st.mean <= 3600 &&
          raw_st.nonzero > 1000)
        img.coverage = (uint8_t) sess.cfg.min_image_coverage;

      GoodixLivenessResult lv;
      goodix_liveness_detect (&raw, &self->pp->cali, &img, &lv);

      GoodixEnrollStatus st = goodix_enroll_add_image (&sess, &img, &lv);
      {
        static gint64 last_log;
        gint64 now = g_get_monotonic_time ();
        if (st == GOODIX_ENROLL_OK || st == GOODIX_ENROLL_COMPLETED ||
            now - last_log > G_USEC_PER_SEC)
          {
            fp_dbg ("Goodix521d: enroll stage=%u/%u status=%d cov=%u q=%u mean=%u span=%u",
                     sess.used_num, sess.cfg.general_samples, (int) st,
                     img.coverage, img.quality, raw_st.mean, span);
            last_log = now;
          }
      }

      /* Flat/noisy frames are not a press — keep waiting without a retry flood. */
      if (st == GOODIX_ENROLL_LOW_COVERAGE && span < 600)
        {
          g_usleep (200000);
          continue;
        }

      if (st == GOODIX_ENROLL_OK || st == GOODIX_ENROLL_COMPLETED)
        {
          post_enroll_progress (dev, (gint) sess.used_num, NULL, NULL);
          if (st == GOODIX_ENROLL_COMPLETED)
            break;
        }
      else if (st == GOODIX_ENROLL_DUPLICATE_AREA)
        {
          post_enroll_progress (dev, (gint) sess.used_num, NULL,
                                fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
        }
      else if (st == GOODIX_ENROLL_LOW_COVERAGE)
        {
          post_enroll_progress (dev, (gint) sess.used_num, NULL,
                                fpi_device_retry_new (FP_DEVICE_RETRY_TOO_SHORT));
        }
      else
        {
          post_enroll_progress (dev, (gint) sess.used_num, NULL,
                                fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
        }

      usb_wait_finger_up (self, cancellable);
    }

  if (g_cancellable_is_cancelled (cancellable))
    {
      g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                               "Enrollment cancelled");
      return;
    }

  GoodixTemplate final_tpl;
  if (!goodix_enroll_finish (&sess, &final_tpl))
    {
      g_task_return_new_error (task, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                               "Failed to finalize Goodix template");
      return;
    }

  size_t pack_sz = goodix_template_packed_size (&final_tpl);
  g_autofree uint8_t *packed = g_malloc (pack_sz);
  size_t out_len = 0;
  if (!goodix_template_pack (&final_tpl, packed, pack_sz, &out_len))
    {
      g_task_return_new_error (task, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                               "Failed to pack Goodix template");
      return;
    }

  fpi_print_set_type (td->template_print, FPI_PRINT_RAW);
  GVariant *vdata = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE, packed, out_len, 1);
  g_object_set (td->template_print, "fpi-data", vdata, NULL);

  g_task_return_pointer (task, g_object_ref (td->template_print), g_object_unref);
}

static void
enroll_done_cb (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  GError *error = NULL;
  FpPrint *print = g_task_propagate_pointer (G_TASK (res), &error);
  (void) user_data;

  fpi_device_enroll_complete (dev, print, error);
}

static void
goodix521d_enroll (FpDevice *device)
{
  FpPrint *print = NULL;
  fpi_device_get_enroll_data (device, &print);

  EnrollTaskData *td = g_new0 (EnrollTaskData, 1);
  td->template_print = g_object_ref (print);

  g_autoptr(GTask) task = g_task_new (device, fpi_device_get_cancellable (device),
                                      enroll_done_cb, NULL);
  g_task_set_task_data (task, td, (GDestroyNotify) enroll_task_data_free);
  g_task_run_in_thread (task, enroll_thread_func);
}

/* ---------- Verify & Identify (Milan_v_3.01.09.11 matcher + templateStudy) ---------- */

typedef struct
{
  gboolean   is_verify;
  GPtrArray *prints;      /* array of FpPrint* */
  FpPrint   *matched_print;
  gboolean   matched;
  gboolean   retry_needed;
  FpDeviceRetry retry_code;
} MatchTaskData;

static void
match_task_data_free (MatchTaskData *d)
{
  g_clear_pointer (&d->prints, g_ptr_array_unref);
  g_clear_object (&d->matched_print);
  g_free (d);
}

static void
match_thread_func (GTask        *task,
                   gpointer      source_object,
                   gpointer      task_data,
                   GCancellable *cancellable)
{
  FpiDeviceGoodix521d *self = FPI_DEVICE_GOODIX521D (source_object);
  MatchTaskData *md = task_data;
  GError *error = NULL;

  /* Unpack all candidate Goodix templates from FpPrint fpi-data */
  guint n_prints = md->prints ? md->prints->len : 0;
  g_autofree GoodixTemplate **cands = g_new0 (GoodixTemplate *, MAX (n_prints, 1));
  g_autofree guint *cand_to_print = g_new0 (guint, MAX (n_prints, 1));
  size_t n_valid = 0;

  for (guint i = 0; i < n_prints; i++)
    {
      FpPrint *p = g_ptr_array_index (md->prints, i);
      g_autoptr(GVariant) vdata = NULL;
      g_object_get (p, "fpi-data", &vdata, NULL);
      if (!vdata)
        continue;
      gsize blen = 0;
      const uint8_t *bytes = g_variant_get_fixed_array (vdata, &blen, 1);
      GoodixTemplate *tpl = g_new0 (GoodixTemplate, 1);
      if (goodix_template_unpack (bytes, blen, tpl))
        {
          cands[n_valid] = tpl;
          cand_to_print[n_valid] = i;
          n_valid++;
        }
      else
        {
          g_free (tpl);
        }
    }

  GoodixRawFrame raw;
  if (!usb_wait_and_capture_finger (self, FP_DEVICE (self), &raw, cancellable, &error))
    {
      for (size_t i = 0; i < n_valid; i++) g_free (cands[i]);
      g_task_return_error (task, error);
      return;
    }

  GoodixImage8 img;
  uint8_t fg_mask[GOODIX_MAX_PIXELS];
  goodix_preprocess_frame (self->pp, &raw, &img, fg_mask);

  GoodixQualityInfo qi;
  goodix_get_quality (&img, fg_mask, &qi);

  if (qi.coverage < self->alg_cfg.min_image_coverage)
    {
      md->retry_needed = TRUE;
      md->retry_code = FP_DEVICE_RETRY_TOO_SHORT;
    }
  else if (n_valid > 0)
    {
      GoodixIdentifyResult res;
      if (goodix_identify_image (&self->alg_cfg, &img, cands, n_valid, TRUE, &res))
        {
          fp_dbg ("identify matched=%d idx=%d score=%u inliers=%u study=%d",
                  res.matched, res.matched_index, res.score, res.inliers, res.template_updated);
          if (res.matched && res.matched_index >= 0 && (size_t) res.matched_index < n_valid)
            {
              guint pidx = cand_to_print[res.matched_index];
              md->matched = TRUE;
              md->matched_print = g_object_ref (g_ptr_array_index (md->prints, pidx));
            }
        }
    }

  for (size_t i = 0; i < n_valid; i++)
    g_free (cands[i]);

  g_task_return_boolean (task, TRUE);
}

static void
match_done_cb (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  GTask *task = G_TASK (res);
  MatchTaskData *md = g_task_get_task_data (task);
  GError *error = NULL;
  (void) user_data;

  gboolean ok = g_task_propagate_boolean (task, &error);
  if (!ok)
    {
      if (md->is_verify)
        fpi_device_verify_complete (dev, error);
      else
        fpi_device_identify_complete (dev, error);
      return;
    }

  if (md->retry_needed)
    {
      GError *rerr = fpi_device_retry_new (md->retry_code);
      if (md->is_verify)
        {
          fpi_device_verify_report (dev, FPI_MATCH_ERROR, NULL, rerr);
          fpi_device_verify_complete (dev, NULL);
        }
      else
        {
          fpi_device_identify_report (dev, NULL, NULL, rerr);
          fpi_device_identify_complete (dev, NULL);
        }
      return;
    }

  if (md->is_verify)
    {
      fpi_device_verify_report (dev, md->matched ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL, NULL, NULL);
      fpi_device_verify_complete (dev, NULL);
    }
  else
    {
      fpi_device_identify_report (dev, md->matched ? md->matched_print : NULL, NULL, NULL);
      fpi_device_identify_complete (dev, NULL);
    }
}

static void
goodix521d_verify (FpDevice *device)
{
  FpPrint *print = NULL;
  fpi_device_get_verify_data (device, &print);

  MatchTaskData *md = g_new0 (MatchTaskData, 1);
  md->is_verify = TRUE;
  md->prints = g_ptr_array_new_with_free_func (g_object_unref);
  if (print)
    g_ptr_array_add (md->prints, g_object_ref (print));

  g_autoptr(GTask) task = g_task_new (device, fpi_device_get_cancellable (device),
                                      match_done_cb, NULL);
  g_task_set_task_data (task, md, (GDestroyNotify) match_task_data_free);
  g_task_run_in_thread (task, match_thread_func);
}

static void
goodix521d_identify (FpDevice *device)
{
  GPtrArray *gallery = NULL;
  fpi_device_get_identify_data (device, &gallery);

  MatchTaskData *md = g_new0 (MatchTaskData, 1);
  md->is_verify = FALSE;
  md->prints = g_ptr_array_new_with_free_func (g_object_unref);
  if (gallery)
    {
      for (guint i = 0; i < gallery->len; i++)
        g_ptr_array_add (md->prints, g_object_ref (g_ptr_array_index (gallery, i)));
    }

  g_autoptr(GTask) task = g_task_new (device, fpi_device_get_cancellable (device),
                                      match_done_cb, NULL);
  g_task_set_task_data (task, md, (GDestroyNotify) match_task_data_free);
  g_task_run_in_thread (task, match_thread_func);
}

/* ---------- Capture (returns preprocessed 64x80 FpImage) ---------- */

static void
capture_thread_func (GTask        *task,
                     gpointer      source_object,
                     gpointer      task_data,
                     GCancellable *cancellable)
{
  FpiDeviceGoodix521d *self = FPI_DEVICE_GOODIX521D (source_object);
  GError *error = NULL;
  GoodixRawFrame raw;
  (void) task_data;

  if (!usb_wait_and_capture_finger (self, FP_DEVICE (self), &raw, cancellable, &error))
    {
      g_task_return_error (task, error);
      return;
    }

  GoodixImage8 img;
  goodix_preprocess_frame (self->pp, &raw, &img, NULL);

  FpImage *fp_img = fp_image_new (img.width, img.height);
  memcpy (fp_img->data, img.pixels, (size_t) img.width * img.height);
  g_task_return_pointer (task, fp_img, g_object_unref);
}

static void
capture_done_cb (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *dev = FP_DEVICE (source);
  GError *error = NULL;
  FpImage *img = g_task_propagate_pointer (G_TASK (res), &error);
  (void) user_data;

  fpi_device_capture_complete (dev, img, error);
}

static void
goodix521d_capture (FpDevice *device)
{
  g_autoptr(GTask) task = g_task_new (device, fpi_device_get_cancellable (device),
                                      capture_done_cb, NULL);
  g_task_run_in_thread (task, capture_thread_func);
}

/* ---------- GObject boilerplate ---------- */

static const FpIdEntry id_table[] = {
  { .vid = GOODIX_USB_VID, .pid = GOODIX_USB_PID_521D },
  { .vid = GOODIX_USB_VID, .pid = GOODIX_USB_PID_501D },
  { .vid = GOODIX_USB_VID, .pid = GOODIX_USB_PID_5750 },
  { .vid = 0, .pid = 0, .driver_data = 0 },
};

static void
fpi_device_goodix521d_init (FpiDeviceGoodix521d *self)
{
  self->sensor_type = GOODIX_SENSOR_GF5298_MILAN_HUHV;
  self->width = GOODIX_521D_WIDTH;
  self->height = GOODIX_521D_HEIGHT;
}

static void
fpi_device_goodix521d_finalize (GObject *object)
{
  FpiDeviceGoodix521d *self = FPI_DEVICE_GOODIX521D (object);

  g_clear_pointer (&self->tls, goodix_tls_server_free);
  g_clear_pointer (&self->pp, g_free);
  g_clear_pointer (&self->base_frame, g_free);

  G_OBJECT_CLASS (fpi_device_goodix521d_parent_class)->finalize (object);
}

static void
fpi_device_goodix521d_class_init (FpiDeviceGoodix521dClass *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  object_class->finalize = fpi_device_goodix521d_finalize;

  dev_class->id = "goodix521d";
  dev_class->full_name = "Goodix 521d Native Fingerprint Sensor (Milan HUHV + Goodix Engine)";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = GOODIX521D_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->open     = goodix521d_open;
  dev_class->close    = goodix521d_close;
  dev_class->enroll   = goodix521d_enroll;
  dev_class->verify   = goodix521d_verify;
  dev_class->identify = goodix521d_identify;
  dev_class->capture  = goodix521d_capture;

  fpi_device_class_auto_initialize_features (dev_class);
}
