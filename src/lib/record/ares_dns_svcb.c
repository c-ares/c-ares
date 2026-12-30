/* MIT License
 *
 * Copyright (c) 2026 The c-ares project and its contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ares_private.h"

static ares_dns_rr_key_t svcb_params(const ares_dns_rr_t *rr)
{
  return ares_dns_rr_get_type(rr) == ARES_REC_TYPE_HTTPS ? ARES_RR_HTTPS_PARAMS
                                                         : ARES_RR_SVCB_PARAMS;
}

/* All four parameters below require a nonempty value (RFC 9460, sections 7 and
 * 8). */
static ares_status_t svcb_value(const ares_dns_rr_t *rr, unsigned short key,
                                ares_buf_t **buf)
{
  const unsigned char *val;
  size_t               len;

  if (!ares_dns_rr_get_opt_byid(rr, svcb_params(rr), key, &val, &len)) {
    return ARES_ENODATA;
  }
  if (len == 0) {
    return ARES_EBADRESP;
  }
  *buf = ares_buf_create_const(val, len);
  if (*buf == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  return ARES_SUCCESS;
}

ares_status_t ares_dns_svcb_alpn(const ares_dns_rr_t *rr, const char *protocol,
                                 ares_bool_t *found)
{
  ares_buf_t   *buf;
  ares_status_t status = svcb_value(rr, ARES_SVCB_PARAM_ALPN, &buf);

  *found = ARES_FALSE;
  if (status != ARES_SUCCESS) {
    return status;
  }
  /* RFC 9460 section 7.1.1: check the entire list even after a match. */
  while (ares_buf_len(buf) != 0) {
    unsigned char len;
    if (ares_buf_fetch_bytes(buf, &len, 1) != ARES_SUCCESS || len == 0) {
      status = ARES_EBADRESP;
      break;
    }
    if (len == ares_strlen(protocol) &&
        ares_buf_begins_with(buf, (const unsigned char *)protocol, len)) {
      *found = ARES_TRUE;
    }
    if (ares_buf_consume(buf, len) != ARES_SUCCESS) {
      status = ARES_EBADRESP;
      break;
    }
  }
  ares_buf_destroy(buf);
  return status;
}

ares_status_t ares_dns_svcb_port(const ares_dns_rr_t *rr, unsigned short *port)
{
  ares_buf_t   *buf;
  ares_status_t status = svcb_value(rr, ARES_SVCB_PARAM_PORT, &buf);

  if (status != ARES_SUCCESS) {
    return status;
  }
  /* RFC 9460 section 7.2: exactly one two-octet port. */
  if (ares_buf_fetch_be16(buf, port) != ARES_SUCCESS ||
      ares_buf_len(buf) != 0) {
    status = ARES_EBADRESP;
  }
  ares_buf_destroy(buf);
  return status;
}

ares_status_t ares_dns_svcb_hint(const ares_dns_rr_t    *rr,
                                 const struct ares_addr *addr,
                                 ares_bool_t            *found)
{
  ares_buf_t          *buf;
  size_t               width;
  const unsigned char *ip = ares_addr_bytes(addr, &width);
  unsigned short       key =
    width == 4 ? ARES_SVCB_PARAM_IPV4HINT : ARES_SVCB_PARAM_IPV6HINT;
  unsigned short other =
    width == 4 ? ARES_SVCB_PARAM_IPV6HINT : ARES_SVCB_PARAM_IPV4HINT;
  size_t        len;
  ares_status_t status;

  *found = ARES_FALSE;
  if (ip == NULL) {
    return ARES_EFORMERR;
  }
  /* A malformed hint of either family invalidates the record. */
  if (ares_dns_rr_get_opt_byid(rr, svcb_params(rr), other, NULL, &len) &&
      (len == 0 || len % (width == 4 ? 16 : 4) != 0)) {
    return ARES_EBADRESP;
  }
  status = svcb_value(rr, key, &buf);
  if (status != ARES_SUCCESS) {
    return status;
  }
  /* RFC 9460 section 7.3: a sequence of complete addresses. */
  while (ares_buf_len(buf) != 0) {
    if (ares_buf_begins_with(buf, ip, width)) {
      *found = ARES_TRUE;
    }
    if (ares_buf_consume(buf, width) != ARES_SUCCESS) {
      status = ARES_EBADRESP;
      break;
    }
  }
  ares_buf_destroy(buf);
  return status;
}

ares_status_t ares_dns_svcb_mandatory(const ares_dns_rr_t  *rr,
                                      const unsigned short *keys, size_t nkeys,
                                      ares_bool_t *supported)
{
  ares_buf_t    *buf;
  unsigned short prev   = ARES_SVCB_PARAM_MANDATORY;
  ares_status_t  status = svcb_value(rr, ARES_SVCB_PARAM_MANDATORY, &buf);

  *supported = ARES_TRUE;
  if (status != ARES_SUCCESS) {
    return status;
  }
  /* RFC 9460 section 8: strictly increasing, excluding mandatory itself.
   * A missing key is malformed, an unknown key just means incompatible. */
  while (ares_buf_len(buf) != 0) {
    unsigned short key;
    size_t         i;
    if (ares_buf_fetch_be16(buf, &key) != ARES_SUCCESS || key <= prev ||
        !ares_dns_rr_get_opt_byid(rr, svcb_params(rr), key, NULL, NULL)) {
      status = ARES_EBADRESP;
      break;
    }
    prev = key;
    for (i = 0; i < nkeys; i++) {
      if (key == ARES_UNSAFE_BUFFERS(keys[i])) {
        break;
      }
    }
    if (i == nkeys) {
      *supported = ARES_FALSE;
    }
  }
  ares_buf_destroy(buf);
  return status;
}
