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

/* Whether a record has this type and owner. */
static ares_bool_t ddr_match(const ares_dns_rr_t *rr, ares_dns_rec_type_t type,
                             const char *owner)
{
  return ares_dns_rr_get_type(rr) == type &&
             ares_dns_rr_get_class(rr) == ARES_CLASS_IN &&
             ares_strcaseeq(owner, ares_dns_rr_get_name(rr))
           ? ARES_TRUE
           : ARES_FALSE;
}

/* RFC 9460 section 2.5: a target of ".", which is empty after parsing, stands
 * for the owner name in ServiceMode and for no service in AliasMode. */
static const char *ddr_target(const ares_dns_rr_t *rr, const char *root)
{
  const char *target = ares_dns_rr_get_str(rr, ARES_RR_SVCB_TARGET);
  return ares_strlen(target) == 0 || ares_streq(target, ".") ? root : target;
}

/* Keys that may be mandatory: this file handles all of them. */
static ares_bool_t ddr_key_supported(unsigned short key)
{
  switch (key) {
    case ARES_SVCB_PARAM_ALPN:
    case ARES_SVCB_PARAM_NO_DEFAULT_ALPN:
    case ARES_SVCB_PARAM_PORT:
    case ARES_SVCB_PARAM_IPV4HINT:
    case ARES_SVCB_PARAM_IPV6HINT:
      return ARES_TRUE;
    default:
      break;
  }
  return ARES_FALSE;
}

/* RFC 9460 sections 2.2 and 7.1: validate even incompatible records. */
static ares_status_t ddr_params(const ares_dns_rr_t    *rr,
                                const struct ares_addr *addr,
                                ares_bool_t *compatible, ares_bool_t *hint)
{
  struct ares_addr other;
  unsigned short   port = DDR_DOT_PORT;
  ares_bool_t      dot;
  ares_bool_t      supported;
  ares_bool_t      ignored;
  ares_status_t    status;
  size_t           len;

  if (ares_dns_rr_get_opt_byid(rr, ARES_RR_SVCB_PARAMS,
                               ARES_SVCB_PARAM_NO_DEFAULT_ALPN, NULL, &len) &&
      len != 0) {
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
  /* Only validates the hint of the other family, any address does. */
  memset(&other, 0, sizeof(other));
  other.family = addr->family == AF_INET ? AF_INET6 : AF_INET;
  status       = ares_dns_svcb_hint(rr, &other, &ignored);
  if (status != ARES_SUCCESS && status != ARES_ENODATA) {
    return status;
  }
  status = ares_dns_svcb_mandatory(rr, ddr_key_supported, &supported);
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
  ares_dns_rec_type_t type;
  ares_dns_class_t    cls;
  ares_bool_t         found   = ARES_FALSE;
  unsigned int        minimum = 0xFFFFFFFF;

  *usable = ARES_FALSE;
  *ttl    = 0;
  *alias  = NULL;
  if (ares_dns_record_query_cnt(rec) != 1 || n > DDR_MAX_RECORDS ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL) > DDR_MAX_RECORDS ||
      ares_dns_record_query_get(rec, 0, &owner, &type, &cls) != ARES_SUCCESS ||
      type != ARES_REC_TYPE_SVCB || cls != ARES_CLASS_IN) {
    return ARES_EBADRESP;
  }

  /* RFC 9460 section 3: resolve CNAMEs before consulting SVCB records. */
  do {
    for (i = 0; i < n; i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
      if (ddr_match(rr, ARES_REC_TYPE_CNAME, owner)) {
        if (++hops > n) {
          return ARES_EBADRESP;
        }
        owner = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
        if (ares_dns_rr_get_ttl(rr) < minimum) {
          minimum = ares_dns_rr_get_ttl(rr);
        }
        break;
      }
    }
  } while (i < n);

  /* RFC 9460 sections 2.4.1 and 2.4.2: AliasMode overrides every ServiceMode
   * record in the set, and its own parameters are ignored. */
  for (i = 0; i < n; i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (ddr_match(rr, ARES_REC_TYPE_SVCB, owner) &&
        ares_dns_rr_get_u16(rr, ARES_RR_SVCB_PRIORITY) == 0) {
      if (ares_dns_rr_get_ttl(rr) < minimum) {
        minimum = ares_dns_rr_get_ttl(rr);
      }
      *alias = ddr_target(rr, NULL);
      *ttl   = minimum;
      return ARES_SUCCESS;
    }
  }

  for (i = 0; i < n; i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    const char   *target;
    ares_bool_t   hint;
    ares_bool_t   compatible;
    ares_status_t status;
    if (!ddr_match(rr, ARES_REC_TYPE_SVCB, owner)) {
      continue;
    }
    status = ddr_params(rr, addr, &compatible, &hint);
    if (status != ARES_SUCCESS) {
      return status;
    }
    target = ddr_target(rr, owner);
    /* RFC 9462 section 4: resolver.arpa is reserved for discovery. */
    if (!compatible || ares_strcaseeq(target, "resolver.arpa") ||
        ares_str_caseendswith(target, ".resolver.arpa") ||
        !ddr_address(rec, target, addr, hint)) {
      continue;
    }
    if (ares_dns_rr_get_ttl(rr) < minimum) {
      minimum = ares_dns_rr_get_ttl(rr);
    }
    found = ARES_TRUE;
  }
  *usable = found;
  *ttl    = found ? minimum : 0;
  return ARES_SUCCESS;
}
