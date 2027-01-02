/* MIT License
 *
 * Copyright (c) 2023 Brad House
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
#include <limits.h>
#ifdef HAVE_STDINT_H
#  include <stdint.h>
#endif


static ares_status_t ares_dns_write_header(const ares_dns_record_t *dnsrec,
                                           ares_buf_t              *buf)
{
  unsigned short u16;
  unsigned short opcode;
  unsigned short rcode;

  ares_status_t  status;

  /* ID */
  status = ares_buf_append_be16(buf, dnsrec->id);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Flags */
  u16 = 0;

  /* QR */
  if (dnsrec->flags & ARES_FLAG_QR) {
    u16 |= 0x8000;
  }

  /* OPCODE */
  opcode   = (unsigned short)(dnsrec->opcode & 0xF);
  opcode <<= 11;
  u16     |= opcode;

  /* AA */
  if (dnsrec->flags & ARES_FLAG_AA) {
    u16 |= 0x400;
  }

  /* TC */
  if (dnsrec->flags & ARES_FLAG_TC) {
    u16 |= 0x200;
  }

  /* RD */
  if (dnsrec->flags & ARES_FLAG_RD) {
    u16 |= 0x100;
  }

  /* RA */
  if (dnsrec->flags & ARES_FLAG_RA) {
    u16 |= 0x80;
  }

  /* Z -- unused */

  /* AD */
  if (dnsrec->flags & ARES_FLAG_AD) {
    u16 |= 0x20;
  }

  /* CD */
  if (dnsrec->flags & ARES_FLAG_CD) {
    u16 |= 0x10;
  }

  /* RCODE */
  if (dnsrec->rcode > 15 && ares_dns_get_opt_rr_const(dnsrec) == NULL) {
    /* Must have OPT RR in order to write extended error codes */
    rcode = ARES_RCODE_SERVFAIL;
  } else {
    rcode = (unsigned short)(dnsrec->rcode & 0xF);
  }
  u16 |= rcode;

  status = ares_buf_append_be16(buf, u16);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* QDCOUNT */
  status = ares_buf_append_be16(
    buf, (unsigned short)ares_dns_record_query_cnt(dnsrec));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* ANCOUNT */
  status = ares_buf_append_be16(
    buf, (unsigned short)ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* NSCOUNT */
  status = ares_buf_append_be16(buf, (unsigned short)ares_dns_record_rr_cnt(
                                       dnsrec, ARES_SECTION_AUTHORITY));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* ARCOUNT */
  status = ares_buf_append_be16(buf, (unsigned short)ares_dns_record_rr_cnt(
                                       dnsrec, ARES_SECTION_ADDITIONAL));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_questions(const ares_dns_record_t *dnsrec,
                                              ares_dns_write_ctx_t    *ctx,
                                              ares_buf_t              *buf)
{
  size_t i;

  for (i = 0; i < ares_dns_record_query_cnt(dnsrec); i++) {
    ares_status_t       status;
    const char         *name = NULL;
    ares_dns_rec_type_t qtype;
    ares_dns_class_t    qclass;

    status = ares_dns_record_query_get(dnsrec, i, &name, &qtype, &qclass);
    if (status != ARES_SUCCESS) {
      return status;
    }

    /* Name */
    status = ares_dns_name_write(buf, ctx, ARES_TRUE, name);
    if (status != ARES_SUCCESS) {
      return status;
    }

    /* Type */
    status = ares_buf_append_be16(buf, (unsigned short)qtype);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Class */
    status = ares_buf_append_be16(buf, (unsigned short)qclass);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_rr_name(ares_buf_t           *buf,
                                            const ares_dns_rr_t  *rr,
                                            ares_dns_write_ctx_t *ctx,
                                            ares_bool_t       validate_hostname,
                                            ares_dns_rr_key_t key)
{
  const char *name;

  name = ares_dns_rr_get_str(rr, key);
  if (name == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return ares_dns_name_write(buf, ctx, validate_hostname, name);
}

static ares_status_t ares_dns_write_rr_str(ares_buf_t          *buf,
                                           const ares_dns_rr_t *rr,
                                           ares_dns_rr_key_t    key)
{
  const char   *str;
  size_t        len;
  ares_status_t status;

  str = ares_dns_rr_get_str(rr, key);
  if (str == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  len = ares_strlen(str);
  if (len > 255) {
    return ARES_EFORMERR;
  }

  /* Write 1 byte length */
  status = ares_buf_append_byte(buf, (unsigned char)(len & 0xFF));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (len == 0) {
    return ARES_SUCCESS;
  }

  /* Write string */
  return ares_buf_append(buf, (const unsigned char *)str, len);
}

static ares_status_t ares_dns_write_binstr(ares_buf_t          *buf,
                                           const unsigned char *bin,
                                           size_t               bin_len)
{
  ares_buf_t   *src;
  ares_status_t status;

  /* Single-chunk fast path avoids allocating a const wrapper buffer */
  if (bin_len <= 255) {
    status = ares_buf_append_byte(buf, (unsigned char)(bin_len & 0xFF));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    if (bin_len == 0) {
      return ARES_SUCCESS;
    }
    return ares_buf_append(buf, bin, bin_len);
  }

  src = ares_buf_create_const(bin, bin_len);
  if (src == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* split into possible multiple 255-byte or less length strings */
  while (ares_buf_len(src) > 0) {
    size_t len = ares_buf_len(src);
    if (len > 255) {
      len = 255;
    }

    /* Length */
    status = ares_buf_append_byte(buf, (unsigned char)(len & 0xFF));
    if (status != ARES_SUCCESS) {
      ares_buf_destroy(src); /* LCOV_EXCL_LINE: OutOfMemory */
      return status;         /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* String */
    status = ares_buf_fetch_bytes_into_buf(src, buf, len);
    if (status != ARES_SUCCESS) {
      ares_buf_destroy(src); /* LCOV_EXCL_LINE: OutOfMemory */
      return status;         /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  ares_buf_destroy(src);
  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_rr_abin(ares_buf_t          *buf,
                                            const ares_dns_rr_t *rr,
                                            ares_dns_rr_key_t    key)
{
  ares_status_t status = ARES_EFORMERR;
  size_t        i;
  size_t        cnt = ares_dns_rr_get_abin_cnt(rr, key);

  if (cnt == 0) {
    return ARES_EFORMERR;
  }

  for (i = 0; i < cnt; i++) {
    const unsigned char *bin;
    size_t               bin_len;

    bin = ares_dns_rr_get_abin(rr, key, i, &bin_len);

    status = ares_dns_write_binstr(buf, bin, bin_len);
    if (status != ARES_SUCCESS) {
      break;
    }
  }

  return status;
}

static ares_status_t ares_dns_write_rr_be32(ares_buf_t          *buf,
                                            const ares_dns_rr_t *rr,
                                            ares_dns_rr_key_t    key)
{
  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U32) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  return ares_buf_append_be32(buf, ares_dns_rr_get_u32(rr, key));
}

static ares_status_t ares_dns_write_rr_be16(ares_buf_t          *buf,
                                            const ares_dns_rr_t *rr,
                                            ares_dns_rr_key_t    key)
{
  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U16) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  return ares_buf_append_be16(buf, ares_dns_rr_get_u16(rr, key));
}

static ares_status_t ares_dns_write_rr_u8(ares_buf_t          *buf,
                                          const ares_dns_rr_t *rr,
                                          ares_dns_rr_key_t    key)
{
  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U8) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  return ares_buf_append_byte(buf, ares_dns_rr_get_u8(rr, key));
}

static ares_status_t ares_dns_write_rr_a(ares_buf_t           *buf,
                                         const ares_dns_rr_t  *rr,
                                         ares_dns_write_ctx_t *ctx)
{
  const struct in_addr *addr;
  (void)ctx;

  addr = ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR);
  if (addr == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return ares_buf_append(buf, (const unsigned char *)addr, sizeof(*addr));
}

static ares_status_t ares_dns_write_rr_ns(ares_buf_t           *buf,
                                          const ares_dns_rr_t  *rr,
                                          ares_dns_write_ctx_t *ctx)
{
  return ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_NS_NSDNAME);
}

static ares_status_t ares_dns_write_rr_cname(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  return ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_CNAME_CNAME);
}

static ares_status_t ares_dns_write_rr_soa(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;

  /* MNAME */
  status = ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_SOA_MNAME);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* RNAME */
  status = ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_SOA_RNAME);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* SERIAL */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SOA_SERIAL);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* REFRESH */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SOA_REFRESH);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* RETRY */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SOA_RETRY);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* EXPIRE */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SOA_EXPIRE);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* MINIMUM */
  return ares_dns_write_rr_be32(buf, rr, ARES_RR_SOA_MINIMUM);
}

static ares_status_t ares_dns_write_rr_ptr(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  return ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_PTR_DNAME);
}

static ares_status_t ares_dns_write_rr_hinfo(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;

  (void)ctx;

  /* CPU */
  status = ares_dns_write_rr_str(buf, rr, ARES_RR_HINFO_CPU);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* OS */
  return ares_dns_write_rr_str(buf, rr, ARES_RR_HINFO_OS);
}

static ares_status_t ares_dns_write_rr_mx(ares_buf_t           *buf,
                                          const ares_dns_rr_t  *rr,
                                          ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;

  /* PREFERENCE */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_MX_PREFERENCE);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* EXCHANGE */
  return ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_MX_EXCHANGE);
}

static ares_status_t ares_dns_write_rr_txt(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  (void)ctx;
  return ares_dns_write_rr_abin(buf, rr, ARES_RR_TXT_DATA);
}

static ares_status_t ares_dns_write_rr_sig(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  /* TYPE COVERED */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_SIG_TYPE_COVERED);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* ALGORITHM */
  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_SIG_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* LABELS */
  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_SIG_LABELS);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* ORIGINAL TTL */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SIG_ORIGINAL_TTL);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* EXPIRATION */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SIG_EXPIRATION);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* INCEPTION */
  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_SIG_INCEPTION);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* KEY TAG */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_SIG_KEY_TAG);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* SIGNERS NAME */
  status =
    ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_SIG_SIGNERS_NAME);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* SIGNATURE -- binary, rest of buffer, required to be non-zero length */
  data = ares_dns_rr_get_bin(rr, ARES_RR_SIG_SIGNATURE, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_aaaa(ares_buf_t           *buf,
                                            const ares_dns_rr_t  *rr,
                                            ares_dns_write_ctx_t *ctx)
{
  const struct ares_in6_addr *addr;
  (void)ctx;

  addr = ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR);
  if (addr == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return ares_buf_append(buf, (const unsigned char *)addr, sizeof(*addr));
}

static ares_status_t ares_dns_write_rr_srv(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;

  /* PRIORITY */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_SRV_PRIORITY);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* WEIGHT */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_SRV_WEIGHT);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* PORT */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_SRV_PORT);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* TARGET */
  return ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_SRV_TARGET);
}

static ares_status_t ares_dns_write_rr_naptr(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;

  /* ORDER */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_NAPTR_ORDER);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* PREFERENCE */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_NAPTR_PREFERENCE);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* FLAGS */
  status = ares_dns_write_rr_str(buf, rr, ARES_RR_NAPTR_FLAGS);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* SERVICES */
  status = ares_dns_write_rr_str(buf, rr, ARES_RR_NAPTR_SERVICES);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* REGEXP */
  status = ares_dns_write_rr_str(buf, rr, ARES_RR_NAPTR_REGEXP);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* REPLACEMENT */
  return ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE,
                                ARES_RR_NAPTR_REPLACEMENT);
}

/*! Length of the option code and length fields of an EDNS option (RFC 6891
 *  section 6.1.2) */
#define ARES_EDNS_OPT_HEADER_LEN 4

/*! Write an EDNS padding option (RFC 7830) if the context asks for it.  The
 * rest of the message must have been written already. */
static ares_status_t ares_dns_write_opt_padding(ares_buf_t                 *buf,
                                                const ares_dns_rr_t        *rr,
                                                const ares_dns_write_ctx_t *ctx)
{
  static const unsigned char zeros[ARES_DNS_QUERY_PADDING_BLOCK] = { 0 };
  size_t                     len;
  size_t                     padding;
  ares_status_t              status;

  if (!ctx->pad) {
    return ARES_SUCCESS;
  }

  /* Leave a message of the application alone if it has its own padding, or
   * records besides OPT: a TSIG (RFC 8945) or SIG(0) (RFC 2931) signature would
   * no longer match */
  if (ares_dns_rr_get_opt_byid(rr, ARES_RR_OPT_OPTIONS, ARES_OPT_PARAM_PADDING,
                               NULL, NULL) ||
      ares_dns_record_rr_cnt(rr->parent, ARES_SECTION_ADDITIONAL) != 1) {
    return ARES_SUCCESS;
  }

  len     = ares_buf_len(buf) - ctx->msg_start + ARES_EDNS_OPT_HEADER_LEN;
  padding = len % sizeof(zeros);
  if (padding != 0) {
    padding = sizeof(zeros) - padding;
  }

  /* No room for padding: messages are limited to 64k */
  if (len + padding > 65535) {
    return ARES_SUCCESS;
  }

  status = ares_buf_append_be16(buf, ARES_OPT_PARAM_PADDING);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_be16(buf, (unsigned short)padding);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (padding == 0) {
    return ARES_SUCCESS;
  }
  return ares_buf_append(buf, zeros, padding);
}

static ares_status_t ares_dns_write_rr_opt(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;
  size_t        i;

  /* Append Options */
  for (i = 0; i < ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS); i++) {
    unsigned short       opt;
    size_t               val_len;
    const unsigned char *val;

    opt = ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, i, &val, &val_len);

    /* BE16 option */
    status = ares_buf_append_be16(buf, opt);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* BE16 length */
    status = ares_buf_append_be16(buf, (unsigned short)(val_len & 0xFFFF));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Value */
    if (val && val_len) {
      status = ares_buf_append(buf, val, val_len);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }

  /* The padding option comes last, as its length depends on the others (RFC
   * 8467 section 3) */
  return ares_dns_write_opt_padding(buf, rr, ctx);
}

static ares_status_t ares_dns_write_rr_ds(ares_buf_t           *buf,
                                          const ares_dns_rr_t  *rr,
                                          ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_DS_KEY_TAG);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_DS_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_DS_DIGEST_TYPE);
  if (status != ARES_SUCCESS) {
    return status;
  }

  data = ares_dns_rr_get_bin(rr, ARES_RR_DS_DIGEST, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_sshfp(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_SSHFP_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_SSHFP_FP_TYPE);
  if (status != ARES_SUCCESS) {
    return status;
  }

  data = ares_dns_rr_get_bin(rr, ARES_RR_SSHFP_FINGERPRINT, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_rrsig(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_RRSIG_TYPE_COVERED);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_RRSIG_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_RRSIG_LABELS);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_RRSIG_ORIGINAL_TTL);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_RRSIG_EXPIRATION);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_be32(buf, rr, ARES_RR_RRSIG_INCEPTION);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_RRSIG_KEY_TAG);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* RFC 4034 3.1.7: "A sender MUST NOT use DNS name compression on the
   *                  Signer's Name field when transmitting a RRSIG RR." */
  status = ares_dns_write_rr_name(buf, rr, NULL, ARES_FALSE,
                                  ARES_RR_RRSIG_SIGNERS_NAME);
  if (status != ARES_SUCCESS) {
    return status;
  }

  data = ares_dns_rr_get_bin(rr, ARES_RR_RRSIG_SIGNATURE, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_nsec(ares_buf_t           *buf,
                                            const ares_dns_rr_t  *rr,
                                            ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  /* RFC 4034 4.1.1: "A sender MUST NOT use DNS name compression on the
   *                  Next Domain Name field when transmitting an NSEC RR." */
  status =
    ares_dns_write_rr_name(buf, rr, NULL, ARES_FALSE, ARES_RR_NSEC_NEXT_DOMAIN);
  if (status != ARES_SUCCESS) {
    return status;
  }

  data = ares_dns_rr_get_bin(rr, ARES_RR_NSEC_TYPE_BIT_MAPS, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_dnskey(ares_buf_t           *buf,
                                              const ares_dns_rr_t  *rr,
                                              ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_DNSKEY_FLAGS);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_DNSKEY_PROTOCOL);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_DNSKEY_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status;
  }

  data = ares_dns_rr_get_bin(rr, ARES_RR_DNSKEY_PUBLIC_KEY, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_nsec3(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;
  unsigned char        u8val;

  (void)ctx;

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_NSEC3_HASH_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_NSEC3_FLAGS);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_NSEC3_ITERATIONS);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Salt Length + Salt */
  data = ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_SALT, &len);
  if (len > 255) {
    return ARES_EFORMERR;
  }
  u8val  = (unsigned char)len;
  status = ares_buf_append_byte(buf, u8val);
  if (status != ARES_SUCCESS) {
    return status;
  }
  if (len > 0) {
    status = ares_buf_append(buf, data, len);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  /* Hash Length + Next Hashed Owner Name */
  data = ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_NEXT_HASHED_OWNER, &len);
  if (data == NULL || len == 0 || len > 255) {
    return ARES_EFORMERR;
  }
  u8val  = (unsigned char)len;
  status = ares_buf_append_byte(buf, u8val);
  if (status != ARES_SUCCESS) {
    return status;
  }
  status = ares_buf_append(buf, data, len);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Type Bit Maps */
  data = ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_TYPE_BIT_MAPS, &len);
  if (data != NULL && len > 0) {
    status = ares_buf_append(buf, data, len);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_rr_nsec3param(ares_buf_t           *buf,
                                                  const ares_dns_rr_t  *rr,
                                                  ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;
  unsigned char        u8val;

  (void)ctx;

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_NSEC3PARAM_HASH_ALGORITHM);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_NSEC3PARAM_FLAGS);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_NSEC3PARAM_ITERATIONS);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Salt Length + Salt */
  data = ares_dns_rr_get_bin(rr, ARES_RR_NSEC3PARAM_SALT, &len);
  if (len > 255) {
    return ARES_EFORMERR;
  }
  u8val  = (unsigned char)len;
  status = ares_buf_append_byte(buf, u8val);
  if (status != ARES_SUCCESS) {
    return status;
  }
  if (len > 0) {
    status = ares_buf_append(buf, data, len);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_rr_tlsa(ares_buf_t           *buf,
                                            const ares_dns_rr_t  *rr,
                                            ares_dns_write_ctx_t *ctx)
{
  ares_status_t        status;
  const unsigned char *data;
  size_t               len = 0;

  (void)ctx;

  /* CERT_USAGE */
  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_TLSA_CERT_USAGE);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* SELECTOR */
  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_TLSA_SELECTOR);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* MATCH */
  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_TLSA_MATCH);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* DATA -- binary, rest of buffer, required to be non-zero length */
  data = ares_dns_rr_get_bin(rr, ARES_RR_TLSA_DATA, &len);
  if (data == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, len);
}

static ares_status_t ares_dns_write_rr_svcb(ares_buf_t           *buf,
                                            const ares_dns_rr_t  *rr,
                                            ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;
  size_t        i;

  /* PRIORITY */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_SVCB_PRIORITY);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* TARGET */
  status =
    ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_SVCB_TARGET);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Append Params */
  for (i = 0; i < ares_dns_rr_get_opt_cnt(rr, ARES_RR_SVCB_PARAMS); i++) {
    unsigned short       opt;
    size_t               val_len;
    const unsigned char *val;

    opt = ares_dns_rr_get_opt(rr, ARES_RR_SVCB_PARAMS, i, &val, &val_len);

    /* BE16 option */
    status = ares_buf_append_be16(buf, opt);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* BE16 length */
    status = ares_buf_append_be16(buf, (unsigned short)(val_len & 0xFFFF));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Value */
    if (val && val_len) {
      status = ares_buf_append(buf, val, val_len);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }
  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_rr_https(ares_buf_t           *buf,
                                             const ares_dns_rr_t  *rr,
                                             ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;
  size_t        i;

  /* PRIORITY */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_HTTPS_PRIORITY);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* TARGET */
  status =
    ares_dns_write_rr_name(buf, rr, ctx, ARES_FALSE, ARES_RR_HTTPS_TARGET);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Append Params */
  for (i = 0; i < ares_dns_rr_get_opt_cnt(rr, ARES_RR_HTTPS_PARAMS); i++) {
    unsigned short       opt;
    size_t               val_len;
    const unsigned char *val;

    opt = ares_dns_rr_get_opt(rr, ARES_RR_HTTPS_PARAMS, i, &val, &val_len);

    /* BE16 option */
    status = ares_buf_append_be16(buf, opt);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* BE16 length */
    status = ares_buf_append_be16(buf, (unsigned short)(val_len & 0xFFFF));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Value */
    if (val && val_len) {
      status = ares_buf_append(buf, val, val_len);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }
  return ARES_SUCCESS;
}

static ares_status_t ares_dns_write_rr_uri(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  ares_status_t status;
  const char   *target;

  (void)ctx;

  /* PRIORITY */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_URI_PRIORITY);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* WEIGHT */
  status = ares_dns_write_rr_be16(buf, rr, ARES_RR_URI_WEIGHT);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* TARGET -- not in DNS string format, rest of buffer, required to be
   * non-zero length */
  target = ares_dns_rr_get_str(rr, ARES_RR_URI_TARGET);
  if (target == NULL || ares_strlen(target) == 0) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, (const unsigned char *)target,
                         ares_strlen(target));
}

static ares_status_t ares_dns_write_rr_caa(ares_buf_t           *buf,
                                           const ares_dns_rr_t  *rr,
                                           ares_dns_write_ctx_t *ctx)
{
  const unsigned char *data     = NULL;
  size_t               data_len = 0;
  ares_status_t        status;

  (void)ctx;

  /* CRITICAL */
  status = ares_dns_write_rr_u8(buf, rr, ARES_RR_CAA_CRITICAL);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Tag - RFC 8659 section 4.1: the tag length MUST be at least 1.  The
   * characters are not checked, so a record parsed from a response can
   * always be written back. */
  if (ares_strlen(ares_dns_rr_get_str(rr, ARES_RR_CAA_TAG)) == 0) {
    return ARES_EFORMERR;
  }
  status = ares_dns_write_rr_str(buf, rr, ARES_RR_CAA_TAG);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Value - binary (remaining buffer).  RFC 8659 section 4.1 defines its
   * length as whatever is left of the RDATA, which may be 0 octets. */
  data = ares_dns_rr_get_bin(rr, ARES_RR_CAA_VALUE, &data_len);
  if (data == NULL) {
    return ARES_EFORMERR;
  }

  return ares_buf_append(buf, data, data_len);
}

static ares_status_t ares_dns_write_rr_raw_rr(ares_buf_t           *buf,
                                              const ares_dns_rr_t  *rr,
                                              ares_dns_write_ctx_t *ctx)
{
  const unsigned char *data     = NULL;
  size_t               data_len = 0;

  (void)ctx;

  /* Output raw data.  RDLENGTH 0 is valid on the wire and the parser stores
   * such an RDATA as a NULL buffer with a length of 0 rather than allocating
   * a placeholder, so that is an empty RDATA, not a missing one.  Only a NULL
   * buffer with a length that is not 0 is invalid. */
  data = ares_dns_rr_get_bin(rr, ARES_RR_RAW_RR_DATA, &data_len);
  if (data == NULL && data_len != 0) {
    return ARES_EFORMERR;
  }

  if (data_len == 0) {
    return ARES_SUCCESS;
  }

  return ares_buf_append(buf, data, data_len);
}

static ares_status_t ares_dns_write_rr(const ares_dns_record_t *dnsrec,
                                       ares_dns_write_ctx_t    *ctx,
                                       ares_dns_section_t       section,
                                       ares_buf_t              *buf)
{
  size_t i;

  for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, section); i++) {
    const ares_dns_rr_t  *rr;
    ares_dns_rec_type_t   type;
    ares_bool_t           allow_compress;
    ares_dns_write_ctx_t *ctxptr = NULL;
    size_t                pos_len;
    ares_status_t         status;
    unsigned int          ttl;

    rr = ares_dns_record_rr_get_const(dnsrec, section, i);
    if (rr == NULL) {
      return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    type           = ares_dns_rr_get_type(rr);
    allow_compress = ares_dns_rec_allow_name_comp(type);
    if (allow_compress) {
      ctxptr = ctx;
    }

    /* Name.  Owner names aren't necessarily hostnames: any octets may form a
     * label (RFC 2181 11), e.g. DNS Service Discovery instance names contain
     * spaces (RFC 6763 4.1.1).  The parser accepts them, so the writer must
     * too, or parsed answers can't be written back out. */
    status =
      ares_dns_name_write(buf, ctx, ARES_FALSE, ares_dns_rr_get_name(rr));
    if (status != ARES_SUCCESS) {
      return status;
    }

    /* RAW_RR is an internal marker.  Emit the original wire type. */
    if (type == ARES_REC_TYPE_RAW_RR) {
      status = ares_dns_write_rr_be16(buf, rr, ARES_RR_RAW_RR_TYPE);
    } else {
      status = ares_buf_append_be16(buf, (unsigned short)type);
    }
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* RFC 6891 6.1.2 and 6.1.3.  OPT carries the UDP payload size in
     * CLASS and EDNS metadata in TTL.  Do not age these fields. */
    if (type == ARES_REC_TYPE_OPT) {
      status  = ares_dns_write_rr_be16(buf, rr, ARES_RR_OPT_UDP_SIZE);
      ttl     = (((unsigned int)rr->parent->rcode >> 4) & 0xff) << 24;
      ttl    |= (unsigned int)ares_dns_rr_get_u8(rr, ARES_RR_OPT_VERSION) << 16;
      ttl    |= (unsigned int)ares_dns_rr_get_u16(rr, ARES_RR_OPT_FLAGS);
    } else {
      status =
        ares_buf_append_be16(buf, (unsigned short)ares_dns_rr_get_class(rr));
      ttl = ares_dns_rr_get_ttl(rr);
    }
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_be32(buf, ttl);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Length */
    pos_len = ares_buf_len(buf); /* Save to write real length later */
    status  = ares_buf_append_be16(buf, 0);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Data */
    switch (type) {
      case ARES_REC_TYPE_A:
        status = ares_dns_write_rr_a(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_NS:
        status = ares_dns_write_rr_ns(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_CNAME:
        status = ares_dns_write_rr_cname(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_SOA:
        status = ares_dns_write_rr_soa(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_PTR:
        status = ares_dns_write_rr_ptr(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_HINFO:
        status = ares_dns_write_rr_hinfo(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_MX:
        status = ares_dns_write_rr_mx(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_TXT:
        status = ares_dns_write_rr_txt(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_SIG:
        status = ares_dns_write_rr_sig(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_AAAA:
        status = ares_dns_write_rr_aaaa(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_SRV:
        status = ares_dns_write_rr_srv(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_NAPTR:
        status = ares_dns_write_rr_naptr(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_ANY:
        status = ARES_EFORMERR;
        break;
      case ARES_REC_TYPE_OPT:
        status = ares_dns_write_rr_opt(buf, rr, ctx);
        break;
      case ARES_REC_TYPE_DS:
        status = ares_dns_write_rr_ds(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_SSHFP:
        status = ares_dns_write_rr_sshfp(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_RRSIG:
        status = ares_dns_write_rr_rrsig(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_NSEC:
        status = ares_dns_write_rr_nsec(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_DNSKEY:
        status = ares_dns_write_rr_dnskey(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_NSEC3:
        status = ares_dns_write_rr_nsec3(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_NSEC3PARAM:
        status = ares_dns_write_rr_nsec3param(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_TLSA:
        status = ares_dns_write_rr_tlsa(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_SVCB:
        status = ares_dns_write_rr_svcb(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_HTTPS:
        status = ares_dns_write_rr_https(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_URI:
        status = ares_dns_write_rr_uri(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_CAA:
        status = ares_dns_write_rr_caa(buf, rr, ctxptr);
        break;
      case ARES_REC_TYPE_RAW_RR:
        status = ares_dns_write_rr_raw_rr(buf, rr, ctxptr);
        break;
    }

    if (status != ARES_SUCCESS) {
      return status;
    }

    /* RDLENGTH covers only this record's RDATA (RFC 1035 4.1.3). */
    status = ares_buf_backfill_be16_length(buf, pos_len);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  return ARES_SUCCESS;
}

/* RFC 6891 section 6.1.1: a message carries at most one OPT RR, and only in
 * the additional section.  ares_dns_parse() rejects a second OPT, so never
 * emit one. */
static ares_status_t
  ares_dns_write_validate_opt(const ares_dns_record_t *dnsrec)
{
  size_t sect;
  size_t opt_cnt = 0;

  for (sect = ARES_SECTION_ANSWER; sect <= ARES_SECTION_ADDITIONAL; sect++) {
    size_t i;
    for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, (ares_dns_section_t)sect);
         i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(dnsrec, (ares_dns_section_t)sect, i);
      if (ares_dns_rr_get_type(rr) != ARES_REC_TYPE_OPT) {
        continue;
      }
      if (sect != ARES_SECTION_ADDITIONAL || ++opt_cnt > 1) {
        return ARES_EFORMERR;
      }
    }
  }

  return ARES_SUCCESS;
}

/*! Implementation of ares_dns_write_buf(), with padding if pad is set */
static ares_status_t ares_dns_write_buf_int(const ares_dns_record_t *dnsrec,
                                            ares_bool_t pad, ares_buf_t *buf)
{
  ares_dns_write_ctx_t ctx;
  size_t               orig_len;
  ares_status_t        status;

  if (dnsrec == NULL || buf == NULL) {
    return ARES_EFORMERR;
  }

  status = ares_dns_write_validate_opt(dnsrec);
  if (status != ARES_SUCCESS) {
    return status;
  }

  orig_len = ares_buf_len(buf);

  /* Name compression offsets are relative to the start of the DNS message
   * (RFC 1035 4.1.4), not the start of the buffer, which may already hold
   * data such as a TCP length prefix or previously queued messages. */
  ctx.namelist  = NULL;
  ctx.msg_start = orig_len;
  ctx.compression_budget = 4194304; ctx.pad       = pad;

  status = ares_dns_write_header(dnsrec, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_dns_write_questions(dnsrec, &ctx, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_dns_write_rr(dnsrec, &ctx, ARES_SECTION_ANSWER, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_dns_write_rr(dnsrec, &ctx, ARES_SECTION_AUTHORITY, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_dns_write_rr(dnsrec, &ctx, ARES_SECTION_ADDITIONAL, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Maximum DNS message size is 64k, even over TCP; ares_dns_parse_buf()
   * rejects anything larger */
  if (ares_buf_len(buf) - orig_len > 65535) {
    status = ARES_EBADQUERY;
    goto done;
  }

done:
  ares_array_destroy(ctx.namelist);
  if (status != ARES_SUCCESS) {
    ares_buf_truncate(buf, orig_len);
  }

  return status;
}

ares_status_t ares_dns_write_buf(const ares_dns_record_t *dnsrec,
                                 ares_buf_t              *buf)
{
  return ares_dns_write_buf_int(dnsrec, ARES_FALSE, buf);
}

/*! Implementation of ares_dns_write_buf_tcp(), with padding if pad is set */
static ares_status_t ares_dns_write_buf_tcp_int(const ares_dns_record_t *dnsrec,
                                                ares_bool_t              pad,
                                                ares_buf_t              *buf)
{
  ares_status_t status;
  size_t        orig_len;

  if (dnsrec == NULL || buf == NULL) {
    return ARES_EFORMERR;
  }

  orig_len = ares_buf_len(buf);

  /* Write placeholder for length */
  status = ares_buf_append_be16(buf, 0);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Write message */
  status = ares_dns_write_buf_int(dnsrec, pad, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* RFC 1035 4.2.2.  Exclude the two-byte length prefix itself. */
  status = ares_buf_backfill_be16_length(buf, orig_len);

done:
  if (status != ARES_SUCCESS) {
    ares_buf_truncate(buf, orig_len);
  }
  return status;
}

ares_status_t ares_dns_write_buf_tcp(const ares_dns_record_t *dnsrec,
                                     ares_buf_t              *buf)
{
  return ares_dns_write_buf_tcp_int(dnsrec, ARES_FALSE, buf);
}

ares_status_t ares_dns_write_buf_tcp_padded(const ares_dns_record_t *dnsrec,
                                            ares_buf_t              *buf)
{
  return ares_dns_write_buf_tcp_int(dnsrec, ARES_TRUE, buf);
}

ares_status_t ares_dns_write(const ares_dns_record_t *dnsrec,
                             unsigned char **buf, size_t *buf_len)
{
  ares_buf_t   *b = NULL;
  ares_status_t status;

  if (buf == NULL || buf_len == NULL) {
    return ARES_EFORMERR;
  }

  *buf     = NULL;
  *buf_len = 0;

  if (dnsrec == NULL) {
    return ARES_EFORMERR;
  }

  b = ares_buf_create();
  if (b == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_write_buf(dnsrec, b);

  if (status != ARES_SUCCESS) {
    ares_buf_destroy(b);
    return status;
  }

  *buf = ares_buf_finish_bin(b, buf_len);
  return status;
}

void ares_dns_record_ttl_decrement(ares_dns_record_t *dnsrec,
                                   unsigned int       ttl_decrement)
{
  size_t sect;

  if (dnsrec == NULL) {
    return;
  }

  for (sect = ARES_SECTION_ANSWER; sect <= ARES_SECTION_ADDITIONAL; sect++) {
    size_t i;
    for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, (ares_dns_section_t)sect);
         i++) {
      ares_dns_rr_t *rr =
        ares_dns_record_rr_get(dnsrec, (ares_dns_section_t)sect, i);
      unsigned int ttl = ares_dns_rr_get_ttl(rr);

      /* RFC 6891 6.1.3.  OPT carries EDNS metadata in TTL. */
      if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_OPT) {
        continue;
      }

      ares_dns_rr_set_ttl(rr, ttl > ttl_decrement ? ttl - ttl_decrement : 0);
    }
  }
}
