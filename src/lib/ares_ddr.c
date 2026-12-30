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

/* RFC 9460 section 7.3: an address RRset takes precedence over hints.
 * Only upgrade in place, never dial an address from an unauthenticated RR. */
static ares_bool_t ddr_address(const ares_dns_record_t *rec, const char *target,
                               const struct ares_addr *addr, ares_bool_t hint)
{
  size_t               i;
  size_t               len;
  const unsigned char *ip = ares_addr_bytes(addr, &len);
  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ADDITIONAL, i);
    const void *data =
      len == 4 ? (const void *)ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR)
               : (const void *)ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR);
    if (data && ares_dns_rr_get_class(rr) == ARES_CLASS_IN &&
        ares_strcaseeq(target, ares_dns_rr_get_name(rr))) {
      if (ares_memeq(data, ip, len)) {
        return ARES_TRUE;
      }
      hint = ARES_FALSE;
    }
  }
  return hint;
}

/* RFC 9460 sections 2.2, 7 and 8. Distinguish a malformed value (bad
 * RRset) from an incompatible record (try another ServiceMode record). */
static ares_status_t ddr_params(const ares_dns_rr_t    *rr,
                                const struct ares_addr *addr,
                                unsigned short *port, ares_bool_t *hint)
{
  size_t               i;
  size_t               iplen;
  const unsigned char *ip         = ares_addr_bytes(addr, &iplen);
  ares_bool_t          dot        = ARES_FALSE;
  ares_bool_t          compatible = ARES_TRUE;
  ares_buf_t          *buf        = NULL;
  *port                           = 853;
  for (i = 0; i < ares_dns_rr_get_opt_cnt(rr, ARES_RR_SVCB_PARAMS); i++) {
    const unsigned char *val;
    size_t               len;
    unsigned short       key =
      ares_dns_rr_get_opt(rr, ARES_RR_SVCB_PARAMS, i, &val, &len);
    unsigned short prev = 0;
    if (key == ARES_SVCB_PARAM_NO_DEFAULT_ALPN) {
      if (len) {
        return ARES_EBADRESP;
      }
      continue;
    }
    if (key > ARES_SVCB_PARAM_IPV6HINT || key == ARES_SVCB_PARAM_ECH) {
      continue;
    }
    if (!len) {
      return ARES_EBADRESP;
    }
    buf = ares_buf_create_const(val, len);
    if (!buf) {
      return ARES_ENOMEM;
    }
    while (ares_buf_len(buf)) {
      if (key == ARES_SVCB_PARAM_MANDATORY) {
        unsigned short k;
        if (ares_buf_fetch_be16(buf, &k) || k <= prev) {
          goto malformed;
        }
        prev = k;
        if (k > ARES_SVCB_PARAM_IPV6HINT || k == ARES_SVCB_PARAM_ECH ||
            !ares_dns_rr_get_opt_byid(rr, ARES_RR_SVCB_PARAMS, k, NULL, NULL)) {
          compatible = ARES_FALSE;
        }
      } else if (key == ARES_SVCB_PARAM_ALPN) {
        unsigned char n;
        if (ares_buf_fetch_bytes(buf, &n, 1) || !n) {
          goto malformed;
        }
        if (n == 3 &&
            ares_buf_begins_with(buf, (const unsigned char *)"dot", 3)) {
          dot = ARES_TRUE;
        }
        if (ares_buf_consume(buf, n)) {
          goto malformed;
        }
      } else if (key == ARES_SVCB_PARAM_PORT) {
        if (len != 2 || ares_buf_fetch_be16(buf, port)) {
          goto malformed;
        }
      } else {
        size_t width = key == ARES_SVCB_PARAM_IPV4HINT ? 4 : 16;
        if (width == iplen && ares_buf_begins_with(buf, ip, width)) {
          *hint = ARES_TRUE;
        }
        if (ares_buf_consume(buf, width)) {
          goto malformed;
        }
      }
    }
    ares_buf_destroy(buf);
  }
  /* RFC 9461 sections 4.1 and 4.2: no default ALPN. Restrict ports. */
  return compatible && dot && (*port == 853 || *port >= 1024) ? ARES_SUCCESS
                                                              : ARES_ENODATA;
malformed:
  ares_buf_destroy(buf);
  return ARES_EBADRESP;
}

static int ddr_cmp(const void *a, const void *b)
{
  const ares_ddr_endpoint_t *x = a;
  const ares_ddr_endpoint_t *y = b;
  return x->priority != y->priority ? (int)x->priority - (int)y->priority
                                    : (int)x->tie - (int)y->tie;
}

ares_status_t ares_ddr_select(const ares_dns_record_t *rec,
                              const struct ares_addr  *addr,
                              ares_rand_state *rand_state, ares_array_t *out,
                              const char **alias)
{
  size_t              i;
  size_t              hops = 0;
  size_t              n    = ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER);
  const char         *owner;
  ares_dns_rec_type_t type;
  ares_dns_class_t    cls;
  *alias = NULL;
  if (ares_dns_record_query_cnt(rec) != 1 || n > 64 ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL) > 64 ||
      ares_dns_record_query_get(rec, 0, &owner, &type, &cls) ||
      type != ARES_REC_TYPE_SVCB || cls != ARES_CLASS_IN) {
    return ARES_EBADRESP;
  }
  /* RFC 9460 sections 2.4 and 3: CNAME first, then AliasMode before
   * any ServiceMode records, independent of wire order. */
  do {
    size_t aliases = 0;
    *alias         = NULL;
    for (i = 0; i < n; i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
      if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN ||
          !ares_strcaseeq(owner, ares_dns_rr_get_name(rr))) {
        continue;
      }
      if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_CNAME) {
        if (++hops > n) {
          return ARES_EBADRESP;
        }
        owner = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
        break;
      } else if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_SVCB &&
                 !ares_dns_rr_get_u16(rr, ARES_RR_SVCB_PRIORITY)) {
        unsigned char r;
        ares_rand_bytes(rand_state, &r, 1);
        if (r % ++aliases == 0) {
          *alias = ares_dns_rr_get_str(rr, ARES_RR_SVCB_TARGET);
        }
      }
    }
  } while (i < n);
  if (*alias) {
    return ARES_SUCCESS;
  }
  for (i = 0; i < n; i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    const char         *target;
    ares_ddr_endpoint_t ep;
    ares_bool_t         hint = ARES_FALSE;
    ares_status_t       status;
    if (ares_dns_rr_get_type(rr) != ARES_REC_TYPE_SVCB ||
        ares_dns_rr_get_class(rr) != ARES_CLASS_IN ||
        !ares_strcaseeq(owner, ares_dns_rr_get_name(rr))) {
      continue;
    }
    target = ares_dns_rr_get_str(rr, ARES_RR_SVCB_TARGET);
    if (!ares_strlen(target)) {
      target = owner;
    }
    status = ddr_params(rr, addr, &ep.port, &hint);
    if (status != ARES_ENODATA && status != ARES_SUCCESS) {
      return status;
    }
    /* RFC 9462 section 4 and RFC 9460 section 2.5.2. */
    if (status || ares_strcaseeq(target, "resolver.arpa") ||
        ares_str_caseendswith(target, ".resolver.arpa") ||
        !ddr_address(rec, target, addr, hint)) {
      continue;
    }
    ep.priority = ares_dns_rr_get_u16(rr, ARES_RR_SVCB_PRIORITY);
    ep.ttl      = ares_dns_rr_get_ttl(rr);
    ares_rand_bytes(rand_state, &ep.tie, 1);
    if (ares_array_insertdata_last(out, &ep)) {
      return ARES_ENOMEM;
    }
  }
  return ares_array_sort(out, ddr_cmp);
}

#define DDR_NAME "_dns.resolver.arpa"

static void ddr_retire(ares_conn_t **slot)
{
  if (*slot) {
    (*slot)->flags |= ARES_CONN_FLAG_NONEW;
    *slot           = NULL;
  }
}

void ares_ddr_update(ares_server_t *s, unsigned short port, unsigned int ttl,
                     const ares_timeval_t *now)
{
  if (port != s->ddr_port) {
    ddr_retire(&s->verified);
    if (port) {
      s->verified            = s->candidate;
      s->verified->discovery = ARES_FALSE;
      s->candidate           = NULL;
    }
    s->ddr_port = port;
  }
  s->ddr_ttl = ttl < 60 ? 60 : ttl > 3600 ? 3600 : ttl;
  s->expires = *now;
  ares_timeval_add(&s->expires, s->ddr_ttl * 1000);
}

void ares_ddr_reset(ares_channel_t *channel, ares_server_t *removed,
                    ares_bool_t cancel)
{
  ares_slist_node_t *node =
    removed ? NULL : ares_slist_node_first(channel->servers);
  while (removed || node) {
    ares_server_t *s = removed ? removed : ares_slist_node_val(node);
    if (s->pending) {
      /* The outstanding callback owns the discovery, even after removal. */
      s->pending->server = NULL;
      s->pending         = NULL;
      ddr_retire(&s->candidate);
      if (!cancel) {
        ares_ddr_release(s, removed ? ARES_FALSE : ARES_TRUE);
      }
    }
    if (!cancel) {
      ddr_retire(&s->verified);
      s->ddr_port = 0;
      memset(&s->expires, 0, sizeof(s->expires));
      ares_array_destroy(s->alternates);
      s->alternates = NULL;
    }
    if (removed) {
      break;
    }
    node = ares_slist_node_next(node);
  }
}

static void ddr_result(void *arg, ares_status_t status, size_t timeouts,
                       const ares_dns_record_t *rec);

static void ddr_send(ares_ddr_t *d, const char *name)
{
  ares_dns_record_t *question = NULL;
  ares_server_t     *s        = d->server;
  ares_status_t      status   = ares_dns_record_create_query(
    &question, name, ARES_CLASS_IN, ARES_REC_TYPE_SVCB, 0, ARES_FLAG_RD,
    d->ep.port && (s->channel->flags & ARES_FLAG_EDNS) ? s->channel->ednspsz
                                                       : 0);
  if (status) {
    ddr_result(d, status, 0, NULL);
    return;
  }
  ares_send_nolock(s->channel, s, ARES_SEND_FLAG_NORETRY | ARES_SEND_FLAG_DDR,
                   question, ddr_result, d, NULL);
  ares_dns_record_destroy(question);
}

static void ddr_result(void *arg, ares_status_t status, size_t timeouts,
                       const ares_dns_record_t *rec)
{
  ares_ddr_t    *d     = arg;
  ares_server_t *s     = d->server;
  const char    *alias = NULL;
  unsigned short port  = 0;
  unsigned int   ttl   = 3600;
  ares_timeval_t now;
  (void)timeouts;
  if (!s) {
    goto cleanup;
  }
  if (d->ep.port) {
    ttl = d->ep.ttl;
    if (rec && s->candidate) {
      port = d->ep.port;
      goto done;
    }
    ddr_retire(&s->candidate);
  } else {
    if (rec && !(ares_dns_record_get_flags(rec) & ARES_FLAG_TC) &&
        ares_dns_record_get_rcode(rec) == ARES_RCODE_NXDOMAIN) {
      goto done;
    }
    /* Failure to refresh is not an explicit withdrawal. */
    if (status || !rec || (ares_dns_record_get_flags(rec) & ARES_FLAG_TC) ||
        ares_dns_record_get_rcode(rec) != ARES_RCODE_NOERROR ||
        ares_ddr_select(rec, &s->addr, s->channel->rand_state, d->endpoints,
                        &alias) ||
        (alias && *alias && ++d->aliases > 4)) {
      port = s->ddr_port;
      goto publish;
    }
    if (alias && *alias) {
      ddr_send(d, alias);
      return;
    }
  }
  /* Bound the ports one answer can make us try, and the recursion when
   * connecting fails at once. */
  if (ares_array_len(d->endpoints) && ++d->tries <= 4) {
    ares_array_claim_at(&d->ep, sizeof(d->ep), d->endpoints, 0);
    if (d->ep.port != s->ddr_port) {
      ddr_send(d, DDR_NAME);
      return;
    }
    port = d->ep.port;
    ttl  = d->ep.ttl;
  }
done:
  ares_array_destroy(s->alternates);
  s->alternates = d->endpoints;
  d->endpoints  = NULL;
publish:
  s->pending = NULL;
  ares_tvnow(&now);
  ares_ddr_update(s, port, ttl, &now);
  ares_ddr_release(s, ARES_FALSE);
cleanup:
  ares_array_destroy(d->endpoints);
  ares_free(d);
}

/* Queries wait only while nothing is known, not for a refresh. */
static void ddr_start(ares_server_t *s, ares_ddr_t *d,
                      const ares_timeval_t *now)
{
  s->pending = d;
  d->server  = s;
  if (!s->expires.sec) {
    size_t timeout = ares_metrics_server_timeout(s, now);
    d->until       = *now;
    ares_timeval_add(&d->until, timeout < 2000 ? timeout : 2000);
  }
}

ares_bool_t ares_ddr_retry_used(ares_query_t *q)
{
  return ++q->ddr_retries > ares_slist_len(q->channel->servers) ? ARES_TRUE
                                                                : ARES_FALSE;
}

void ares_ddr_failed(ares_server_t *s)
{
  ares_timeval_t now;
  ares_tvnow(&now);
  ares_ddr_update(s, 0, s->ddr_ttl, &now);
  if (s->channel->sys_up && !s->pending && ares_array_len(s->alternates)) {
    ares_ddr_t *d = ares_malloc_zero(sizeof(*d));
    if (d) {
      memset(&s->expires, 0, sizeof(s->expires));
      ddr_start(s, d, &now);
      d->endpoints  = s->alternates;
      s->alternates = NULL;
      d->tries      = 1;
      ares_array_claim_at(&d->ep, sizeof(d->ep), d->endpoints, 0);
      ddr_send(d, DDR_NAME);
    }
  }
}

ares_bool_t ares_ddr_wait(ares_server_t *s, ares_query_t *q,
                          const ares_timeval_t *now)
{
#ifndef CARES_USE_CRYPTO
  (void)s;
  (void)q;
  (void)now;
  return ARES_FALSE;
#else
  ares_channel_t *ch    = s->channel;
  ares_ddr_t     *d     = s->pending;
  ares_bool_t     start = d ? ARES_FALSE : ARES_TRUE;
  ares_bool_t     wait  = ARES_FALSE;
  if (!ch->sys_up || !(ch->flags & ARES_FLAG_DNS_DDR) || s->tls.use_tls ||
      !ares_timedout(now, &s->expires)) {
    return ARES_FALSE;
  }
  if (start) {
    d = ares_malloc_zero(sizeof(*d));
    if (!d || !(d->endpoints = ares_array_create(sizeof(d->ep), NULL))) {
      ares_free(d);
      ares_ddr_update(s, s->ddr_port, 3600, now);
      return ARES_FALSE;
    }
    ddr_start(s, d, now);
  }
  if (!ares_timedout(now, &d->until)) {
    if (!q) {
      wait = ARES_TRUE;
    } else {
      if (!q->deadline.sec) {
        q->deadline = d->until;
      }
      if (!ares_timedout(now, &q->deadline)) {
        q->timeout =
          ares_timedout(&q->deadline, &d->until) ? d->until : q->deadline;
        q->node_queries_by_timeout =
          ares_slist_insert(ch->queries_by_timeout, q);
        if (q->node_queries_by_timeout) {
          q->waiting = s;
          wait       = ARES_TRUE;
        }
      }
    }
  }
  if (start) {
    ddr_send(d, DDR_NAME);
  }
  if (wait && ch->query_enqueue_cb) {
    ch->query_enqueue_cb(ch->query_enqueue_cb_data);
  }
  return wait;
#endif
}
