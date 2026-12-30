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

/* RFC 9461 section 4.2: restrict DoT to its default port to avoid
 * cross-protocol connections. */
#define DDR_DOT_PORT 853
/* Bound the work of following CNAMEs and matching Additional records. */
#define DDR_MAX_RECORDS 64

/* RFC 9460 section 7.3: an address RRset overrides hints of its family.
 * RFC 9462 section 4: only upgrade at the original resolver address. */
static ares_bool_t ddr_address(const ares_dns_record_t *rec, const char *target,
                               const struct ares_addr *addr, ares_bool_t hint)
{
  size_t i;
  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ADDITIONAL, i);
    struct ares_addr candidate;
    if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN ||
        !ares_strcaseeq(target, ares_dns_rr_get_name(rr))) {
      continue;
    }
    candidate.family = addr->family;
    if (addr->family == AF_INET &&
        ares_dns_rr_get_type(rr) == ARES_REC_TYPE_A) {
      candidate.addr.addr4 = *ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR);
    } else if (addr->family == AF_INET6 &&
               ares_dns_rr_get_type(rr) == ARES_REC_TYPE_AAAA) {
      candidate.addr.addr6 = *ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR);
    } else {
      continue;
    }
    if (ares_addr_equal(&candidate, addr)) {
      return ARES_TRUE;
    }
    hint = ARES_FALSE;
  }
  return hint;
}

static ares_status_t ddr_params(const ares_dns_rr_t    *rr,
                                const struct ares_addr *addr,
                                ares_bool_t *compatible, ares_bool_t *hint)
{
  static const unsigned short keys[] = {
    ARES_SVCB_PARAM_ALPN, ARES_SVCB_PARAM_NO_DEFAULT_ALPN, ARES_SVCB_PARAM_PORT,
    ARES_SVCB_PARAM_IPV4HINT, ARES_SVCB_PARAM_IPV6HINT
  };
  unsigned short port = DDR_DOT_PORT;
  ares_bool_t    dot;
  ares_bool_t    supported;
  ares_status_t  status;
  size_t         len;

  /* RFC 9460 sections 2.2 and 7.1: validate even incompatible records. */
  if (ares_dns_rr_get_opt_byid(rr, ARES_RR_SVCB_PARAMS,
                               ARES_SVCB_PARAM_NO_DEFAULT_ALPN, NULL, &len) &&
      len) {
    return ARES_EBADRESP;
  }
  status = ares_dns_svcb_alpn(rr, "dot", &dot);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status = ares_dns_svcb_port(rr, &port);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status = ares_dns_svcb_hint(rr, addr, hint);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status =
    ares_dns_svcb_mandatory(rr, keys, sizeof(keys) / sizeof(*keys), &supported);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  /* RFC 9461 section 4.1: no default ALPN. */
  *compatible =
    dot && supported && port == DDR_DOT_PORT ? ARES_TRUE : ARES_FALSE;
  return ARES_SUCCESS;
}

ares_status_t ares_ddr_select(const ares_dns_record_t *rec,
                              const struct ares_addr *addr, ares_bool_t *usable,
                              unsigned int *ttl, const char **alias)
{
  size_t              i;
  size_t              hops = 0;
  size_t              n    = ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER);
  const char         *owner;
  const char         *next = NULL;
  ares_dns_rec_type_t type;
  ares_dns_class_t    cls;
  ares_bool_t         found   = ARES_FALSE;
  unsigned int        minimum = 0;

  *usable = ARES_FALSE;
  *ttl    = 0;
  *alias  = NULL;
  if (ares_dns_record_query_cnt(rec) != 1 || n > DDR_MAX_RECORDS ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL) > DDR_MAX_RECORDS ||
      ares_dns_record_query_get(rec, 0, &owner, &type, &cls) ||
      type != ARES_REC_TYPE_SVCB || cls != ARES_CLASS_IN) {
    return ARES_EBADRESP;
  }

  /* RFC 9460 section 3: resolve CNAMEs before consulting SVCB records. */
  do {
    for (i = 0; i < n; i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
      if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_CNAME &&
          ares_dns_rr_get_class(rr) == ARES_CLASS_IN &&
          ares_strcaseeq(owner, ares_dns_rr_get_name(rr))) {
        if (++hops > n) {
          return ARES_EBADRESP;
        }
        owner = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
        break;
      }
    }
  } while (i < n);

  for (i = 0; i < n; i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    const char   *target;
    ares_bool_t   hint;
    ares_bool_t   compatible;
    ares_status_t status;
    if (ares_dns_rr_get_type(rr) != ARES_REC_TYPE_SVCB ||
        ares_dns_rr_get_class(rr) != ARES_CLASS_IN ||
        !ares_strcaseeq(owner, ares_dns_rr_get_name(rr))) {
      continue;
    }
    status = ddr_params(rr, addr, &compatible, &hint);
    if (status != ARES_SUCCESS) {
      return status;
    }
    target = ares_dns_rr_get_str(rr, ARES_RR_SVCB_TARGET);
    /* RFC 9460 sections 2.4 and 2.5: AliasMode wins regardless of order.
     * The root (empty after parsing) means no service in
     * AliasMode, but the owner name in ServiceMode. */
    if (!ares_strlen(target) || ares_streq(target, ".")) {
      target = "";
    }
    if (!ares_dns_rr_get_u16(rr, ARES_RR_SVCB_PRIORITY)) {
      if (!next) {
        next = target;
      }
      continue;
    }
    if (!*target) {
      target = owner;
    }
    /* RFC 9462 section 4: resolver.arpa is reserved for discovery. */
    if (!compatible || ares_strcaseeq(target, "resolver.arpa") ||
        ares_str_caseendswith(target, ".resolver.arpa") ||
        !ddr_address(rec, target, addr, hint)) {
      continue;
    }
    if (!found || ares_dns_rr_get_ttl(rr) < minimum) {
      minimum = ares_dns_rr_get_ttl(rr);
    }
    found = ARES_TRUE;
  }
  if (next) {
    *alias = *next ? next : NULL;
  } else {
    *usable = found;
    *ttl    = minimum;
  }
  return ARES_SUCCESS;
}
