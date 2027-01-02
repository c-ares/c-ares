/* MIT License
 *
 * Copyright (c) 2019 Andrew Selivanov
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

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif
#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif
#ifdef HAVE_ARPA_INET_H
#  include <arpa/inet.h>
#endif

#ifdef HAVE_STRINGS_H
#  include <strings.h>
#endif

#ifdef HAVE_LIMITS_H
#  include <limits.h>
#endif

/* Maximum number of CNAME hops followed within one answer section, matching
 * recursive resolvers.  This also bounds the parsing cost: each hop rescans
 * the answer section, so without the cap a long chain chosen by the server
 * would make parsing quadratic. */
#define ARES_MAX_CNAME_CHAIN 16

static ares_status_t append_cname_rr(const ares_dns_rr_t         *rr,
                                     struct ares_addrinfo_cname **cnames,
                                     struct ares_addrinfo_cname **tail,
                                     const char **hostname, ares_bool_t *got)
{
  struct ares_addrinfo_cname *cname;
  const char                 *owner = ares_dns_rr_get_name(rr);
  const char *target = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);

  cname = ares_append_addrinfo_cname(cnames, tail);
  if (cname == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  cname->ttl   = ares_dns_ttl_as_int(ares_dns_rr_get_ttl(rr));
  cname->alias = ares_strdup(owner);
  if (cname->alias == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  cname->name = ares_strdup(target);
  if (cname->name == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  *hostname = target;
  *got      = ARES_TRUE;
  return ARES_SUCCESS;
}

static ares_bool_t cname_alias_seen(const struct ares_addrinfo_cname *cnames,
                                    const char                       *name)
{
  const struct ares_addrinfo_cname *cur;

  for (cur = cnames; cur != NULL; cur = cur->next) {
    if (ares_strcaseeq(cur->alias, name)) {
      return ARES_TRUE;
    }
  }
  return ARES_FALSE;
}

/* RFC 1034 section 3.6.2: a CNAME's target is the canonical name and chains
 * are followed starting from the queried name, regardless of wire order.
 * RFC 2181 section 10.1 states that a name with a CNAME record must have no
 * other data, so taking the first matching CNAME for each owner is acceptable.
 * Stop if a loop is encountered or once ARES_MAX_CNAME_CHAIN hops have been
 * followed, keeping the canonical name reached so far rather than failing the
 * lookup. */
static ares_status_t follow_cname_chain(const ares_dns_record_t *dnsrec,
                                        size_t ancount, const char **hostname,
                                        struct ares_addrinfo_cname **cnames,
                                        struct ares_addrinfo_cname **tail,
                                        ares_bool_t                 *got)
{
  size_t hops;

  for (hops = 0; hops < ARES_MAX_CNAME_CHAIN; hops++) {
    size_t               i;
    const ares_dns_rr_t *found = NULL;
    ares_status_t        status;

    if (cname_alias_seen(*cnames, *hostname)) {
      break;
    }

    for (i = 0; i < ancount; i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, i);

      if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN ||
          ares_dns_rr_get_type(rr) != ARES_REC_TYPE_CNAME) {
        continue;
      }

      if (ares_strcaseeq(ares_dns_rr_get_name(rr), *hostname)) {
        found = rr;
        break;
      }
    }

    if (found == NULL) {
      break;
    }

    status = append_cname_rr(found, cnames, tail, hostname, got);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

ares_status_t ares_parse_into_addrinfo(const ares_dns_record_t *dnsrec,
                                       ares_bool_t    cname_only_is_enodata,
                                       unsigned short port,
                                       struct ares_addrinfo *ai)
{
  ares_status_t               status;
  size_t                      i;
  size_t                      ancount;
  ares_bool_t                 has_cname = ARES_FALSE;
  const char                 *hostname  = NULL;
  ares_dns_rec_type_t         qtype     = ARES_REC_TYPE_ANY;
  ares_bool_t                 want_a    = ARES_FALSE;
  ares_bool_t                 want_aaaa = ARES_FALSE;
  ares_bool_t                 got_a     = ARES_FALSE;
  ares_bool_t                 got_aaaa  = ARES_FALSE;
  ares_bool_t                 got_cname = ARES_FALSE;
  struct ares_addrinfo_cname *cnames    = NULL;
  struct ares_addrinfo_cname *cnametail = NULL;
  struct ares_addrinfo_node  *nodes     = NULL;
  struct ares_addrinfo_node  *tail      = NULL;

  /* Save question hostname and type */
  status = ares_dns_record_query_get(dnsrec, 0, &hostname, &qtype, NULL);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Only take addresses of the type that was asked for.  RFC 1034 section
   * 4.3.2 puts the RRs that match QTYPE in the answer section (plus any
   * CNAMEs leading to them), so A records in a reply to an AAAA question, or
   * the reverse, do not answer it.  Callers of ares_getaddrinfo() and
   * ares_gethostbyname() rely on getting back only the address family they
   * requested.  An ANY question takes both. */
  if (qtype == ARES_REC_TYPE_A || qtype == ARES_REC_TYPE_ANY) {
    want_a = ARES_TRUE;
  }
  if (qtype == ARES_REC_TYPE_AAAA || qtype == ARES_REC_TYPE_ANY) {
    want_aaaa = ARES_TRUE;
  }

  ancount = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER);
  if (ancount == 0) {
    status = ARES_ENODATA;
    goto done;
  }

  for (i = 0; i < ancount; i++) {
    ares_dns_rec_type_t  rtype;
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, i);

    if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN) {
      continue;
    }

    rtype = ares_dns_rr_get_type(rr);

    /* Issue #683
     * Old code did this hostname sanity check, however it appears this is
     * flawed logic.  Other resolvers don't do this sanity check.  Leaving
     * this code commented out for future reference.
     *
     * rname = ares_dns_rr_get_name(rr);
     * if ((rtype == ARES_REC_TYPE_A || rtype == ARES_REC_TYPE_AAAA) &&
     *     !ares_strcaseeq(rname, hostname)) {
     *   continue;
     * }
     */

    if (rtype == ARES_REC_TYPE_CNAME) {
      const char *owner;
      const char *target;

      /* The owner name is returned to the application as an alias. Reject
       * characters outside the hostname set so a malicious response cannot
       * inject them (CVE-2021-3672); see ares_is_hostnamech(). */
      owner = ares_dns_rr_get_name(rr);
      if (owner == NULL || !ares_is_hostname(owner)) {
        status = ARES_EBADRESP;
        goto done;
      }

      /* The target is returned to the application as a hostname. Reject
       * characters outside the hostname set so a malicious response cannot
       * inject them (CVE-2021-3672); see ares_is_hostnamech(). */
      target = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
      if (target == NULL || !ares_is_hostname(target)) {
        status = ARES_EBADRESP;
        goto done;
      }

      has_cname = ARES_TRUE;
    } else if (rtype == ARES_REC_TYPE_A && want_a) {
      got_a = ARES_TRUE;
      status = ares_append_ai_node(AF_INET, port, ares_dns_rr_get_ttl(rr),
                                   ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR),
                                   &nodes, &tail);
      if (status != ARES_SUCCESS) {
        goto done; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    } else if (rtype == ARES_REC_TYPE_AAAA && want_aaaa) {
      got_aaaa = ARES_TRUE;
      status = ares_append_ai_node(AF_INET6, port, ares_dns_rr_get_ttl(rr),
                                   ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR),
                                   &nodes, &tail);
      if (status != ARES_SUCCESS) {
        goto done; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    } else {
      continue;
    }
  }

  if (has_cname) {
    status = follow_cname_chain(dnsrec, ancount, &hostname, &cnames, &cnametail,
                                &got_cname);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  if (!got_a && !got_aaaa &&
      (!got_cname || (got_cname && cname_only_is_enodata))) {
    status = ARES_ENODATA;
    goto done;
  }

  /* Save the canonical hostname as ai->name.  For AF_UNSPEC lookups, if the
   * server's IPv4 and IPv6 answers disagree (a server inconsistency where one
   * family returns a CNAME and the other does not), do not let the response
   * without a CNAME overwrite the canonical name already set from the other. */
  if (ai->name == NULL || (got_cname && !ares_strcaseeq(ai->name, hostname))) {
    ares_free(ai->name);
    ai->name = ares_strdup(hostname);
    if (ai->name == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  if (got_a || got_aaaa) {
    ares_addrinfo_cat_nodes(&ai->nodes, nodes);
    nodes = NULL;
  }

  if (got_cname) {
    ares_addrinfo_cat_cnames(&ai->cnames, cnames);
    cnames = NULL;
  }

done:
  ares_freeaddrinfo_cnames(cnames);
  ares_freeaddrinfo_nodes(nodes);

  /* compatibility */
  if (status == ARES_EBADNAME) {
    status = ARES_EBADRESP;
  }

  return status;
}
