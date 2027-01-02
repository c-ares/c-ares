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

/* RFC 9462 section 4. Bound initial latency and AliasMode work locally. */
#define DDR_NAME          "_dns.resolver.arpa"
#define DDR_FIRST_WAIT_MS 2000
#define DDR_MAX_ALIASES   4
/* Local policy: only definite negative answers suppress for a full hour. */
#define DDR_NEGATIVE_SEC    3600
#define DDR_BACKOFF_MIN_SEC 60
#define DDR_BACKOFF_MAX_SEC 3600

#define DDR_MIN_TTL_SEC 60
#define DDR_MAX_TTL_SEC 3600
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

/* The response holds a single IN SVCB question, whose name is the first owner,
 * and no more records than are worth looking at. */
static ares_status_t ddr_question(const ares_dns_record_t *rec,
                                  const char             **owner)
{
  ares_dns_rec_type_t type;
  ares_dns_class_t    cls;

  if (ares_dns_record_query_cnt(rec) != 1 ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER) > DDR_MAX_RECORDS ||
      ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL) > DDR_MAX_RECORDS ||
      ares_dns_record_query_get(rec, 0, owner, &type, &cls) != ARES_SUCCESS ||
      type != ARES_REC_TYPE_SVCB || cls != ARES_CLASS_IN) {
    return ARES_EBADRESP;
  }
  return ARES_SUCCESS;
}

static void ddr_min_ttl(const ares_dns_rr_t *rr, unsigned int *minimum)
{
  if (ares_dns_rr_get_ttl(rr) < *minimum) {
    *minimum = ares_dns_rr_get_ttl(rr);
  }
}

/* Return the first answer of the given type owned by owner, or NULL. */
static const ares_dns_rr_t *ddr_find(const ares_dns_record_t *rec,
                                     ares_dns_rec_type_t      type,
                                     const char              *owner)
{
  size_t i;

  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (ddr_match(rr, type, owner)) {
      return rr;
    }
  }
  return NULL;
}

/* RFC 9460 section 3: resolve CNAMEs before consulting SVCB records. */
static ares_status_t ddr_follow_cnames(const ares_dns_record_t *rec,
                                       const char             **owner,
                                       unsigned int            *minimum)
{
  const ares_dns_rr_t *rr;
  size_t               hops = 0;
  size_t               n    = ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER);

  while ((rr = ddr_find(rec, ARES_REC_TYPE_CNAME, *owner)) != NULL) {
    if (++hops > n) {
      return ARES_EBADRESP;
    }
    *owner = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
    ddr_min_ttl(rr, minimum);
  }
  return ARES_SUCCESS;
}

/* RFC 9460 sections 2.4.1 and 2.4.2: AliasMode overrides every ServiceMode
 * record in the set, and its own parameters are ignored. */
static const ares_dns_rr_t *ddr_alias(const ares_dns_record_t *rec,
                                      const char              *owner)
{
  size_t i;

  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (ddr_match(rr, ARES_REC_TYPE_SVCB, owner) &&
        ares_dns_rr_get_u16(rr, ARES_RR_SVCB_PRIORITY) == 0) {
      return rr;
    }
  }
  return NULL;
}

/* Whether one ServiceMode record designates the resolver at this address. */
static ares_status_t ddr_service(const ares_dns_record_t *rec,
                                 const ares_dns_rr_t     *rr,
                                 const struct ares_addr  *addr,
                                 const char *owner, ares_bool_t *usable)
{
  const char   *target = ddr_target(rr, owner);
  ares_bool_t   compatible;
  ares_bool_t   hint;
  ares_status_t status;

  *usable = ARES_FALSE;
  status  = ddr_params(rr, addr, &compatible, &hint);
  if (status != ARES_SUCCESS) {
    return status;
  }
  /* RFC 9462 section 4: resolver.arpa is reserved for discovery. */
  if (compatible && !ares_strcaseeq(target, "resolver.arpa") &&
      !ares_str_caseendswith(target, ".resolver.arpa")) {
    *usable = ddr_address(rec, target, addr, hint);
  }
  return ARES_SUCCESS;
}

ares_status_t ares_ddr_select(const ares_dns_record_t *rec,
                              const struct ares_addr *addr, ares_bool_t *usable,
                              unsigned int *ttl, const char **alias)
{
  const ares_dns_rr_t *rr;
  const char          *owner    = NULL;
  const char          *target   = NULL;
  ares_bool_t          found    = ARES_FALSE;
  unsigned int         minimum  = 0xFFFFFFFF;
  unsigned int         lifetime = 0;
  ares_status_t        status;
  size_t               i;

  status = ddr_question(rec, &owner);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  status = ddr_follow_cnames(rec, &owner, &minimum);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  rr = ddr_alias(rec, owner);
  if (rr != NULL) {
    ddr_min_ttl(rr, &minimum);
    lifetime = minimum;
    target   = ddr_target(rr, NULL);
    goto done;
  }

  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER); i++) {
    ares_bool_t service;
    rr = ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, i);
    if (!ddr_match(rr, ARES_REC_TYPE_SVCB, owner)) {
      continue;
    }
    status = ddr_service(rec, rr, addr, owner, &service);
    if (status != ARES_SUCCESS) {
      /* One malformed record rejects the whole set. */
      found = ARES_FALSE;
      goto done;
    }
    if (service) {
      ddr_min_ttl(rr, &minimum);
      found = ARES_TRUE;
    }
  }
  if (found) {
    lifetime = minimum;
  }

done:
  *usable = found;
  *ttl    = lifetime;
  *alias  = target;
  return status;
}

/* Only reschedule existing nodes. The normal timeout drain dispatches them
 * after the caller has finished walking the server or query list. */
static void ares_ddr_release(ares_server_t *s, ares_bool_t reset)
{
  ares_channel_t    *ch = s->channel;
  ares_llist_node_t *node;
  ares_bool_t        wake = ARES_FALSE;

  for (node = ares_llist_node_first(ch->all_queries); node;
       node = ares_llist_node_next(node)) {
    ares_query_t *q = ares_llist_node_val(node);
    if (q->waiting == s) {
      if (reset) {
        q->waiting = NULL;
      }
      /* The read loop sampled its clock before we got the answer. Use an
       * expired, nonzero deadline so this same pass can dispatch the query. */
      q->timeout.sec  = 0;
      q->timeout.usec = 1;
      ares_slist_node_reinsert(q->node_queries_by_timeout);
      wake = ARES_TRUE;
    }
  }
  if (wake && ch->query_enqueue_cb) {
    ch->query_enqueue_cb(ch->query_enqueue_cb_data);
  }
}

static void ddr_retire(ares_server_t *s)
{
  if (s->ddr_conn) {
    s->ddr_conn->flags |= ARES_CONN_FLAG_NONEW;
    s->ddr_conn         = NULL;
  }
  s->ddr_active = ARES_FALSE;
}

void ares_ddr_reset(ares_channel_t *channel, ares_server_t *server,
                    ares_bool_t cancel)
{
  ares_slist_node_t *node;

  if (channel == NULL || !(channel->flags & ARES_FLAG_DNS_DDR)) {
    return;
  }
  if (server == NULL) {
    for (node = ares_slist_node_first(channel->servers); node;
         node = ares_slist_node_next(node)) {
      ares_ddr_reset(channel, ares_slist_node_val(node), cancel);
    }
    return;
  }

  if (server->ddr_pending) {
    /* The outstanding callback still owns this discovery. It must not
     * publish a result after removal or affect a replacement discovery. */
    server->ddr_pending->server = NULL;
    server->ddr_pending         = NULL;
  } else if (cancel) {
    return;
  }
  if (cancel && server->ddr_active) {
    return;
  }
  ddr_retire(server);
  memset(&server->ddr_expires, 0, sizeof(server->ddr_expires));
  server->ddr_backoff_sec = 0;
  if (!cancel && channel->sys_up) {
    ares_ddr_release(
      server, ares_server_in_channel(channel, server) ? ARES_FALSE : ARES_TRUE);
  }
}

static void ddr_backoff(ares_server_t *s, const ares_timeval_t *now)
{
  unsigned int delay =
    s->ddr_backoff_sec ? s->ddr_backoff_sec * 2 : DDR_BACKOFF_MIN_SEC;
  s->ddr_backoff_sec =
    delay > DDR_BACKOFF_MAX_SEC ? DDR_BACKOFF_MAX_SEC : delay;
  s->ddr_expires = *now;
  ares_timeval_add(&s->ddr_expires, s->ddr_backoff_sec * 1000);
}

unsigned short ares_ddr_port(const ares_server_t *s, ares_query_t *q)
{
  if (q->ddr ? !q->ddr->ttl : !s->ddr_active) {
    return 0;
  }
  if (!q->using_tcp) {
    q->ddr_forced_tcp = ARES_TRUE;
    q->using_tcp      = ARES_TRUE;
  }
  return DDR_DOT_PORT;
}

void ares_ddr_failed(ares_server_t *s)
{
  ares_timeval_t now;
  if (!s->ddr_active) {
    /* A failed confirmation is accounted for by ddr_result. */
    ddr_retire(s);
    return;
  }
  ddr_retire(s);
  if (s->ddr_pending) {
    s->ddr_pending->server = NULL;
    s->ddr_pending         = NULL;
  }
  ares_tvnow(&now);
  ddr_backoff(s, &now);
}

void ares_ddr_conn_failed(ares_conn_t *conn, ares_query_t *writer)
{
  ares_llist_node_t *node;
  ares_server_t     *s;
  if (conn->flags & ARES_CONN_FLAG_DEAD) {
    return;
  }
  s = conn->server;
  if (conn != s->ddr_conn) {
    return;
  }
  /* An established stream may close while idle (RFC 7858 section 3.4).
   * Allow one reconnect for the entire batch before teardown resends it. */
  if (!(conn->flags & ARES_CONN_FLAG_TLS_READY) || !s->ddr_active ||
      (writer && writer->ddr_reconnected)) {
    ares_ddr_failed(s);
    return;
  }
  if (writer) {
    writer->ddr_reconnected = ARES_TRUE;
  }
  for (node = ares_llist_node_first(conn->queries_to_conn); node;
       node = ares_llist_node_next(node)) {
    ares_query_t *q = ares_llist_node_val(node);
    if (q->ddr_reconnected) {
      ares_ddr_failed(s);
      return;
    }
    q->ddr_reconnected = ARES_TRUE;
  }
  s->ddr_conn = NULL;
}

#ifdef CARES_USE_CRYPTO
static void ddr_result(void *arg, ares_status_t status, size_t timeouts,
                       const ares_dns_record_t *rec);

static void ddr_send(ares_ddr_t *d, const char *name)
{
  ares_channel_t    *ch       = d->server->channel;
  ares_dns_record_t *question = NULL;
  ares_status_t      status   = ares_dns_record_create_query(
    &question, name, ARES_CLASS_IN, ARES_REC_TYPE_SVCB, 0, ARES_FLAG_RD,
    ch->flags & ARES_FLAG_EDNS ? ch->ednspsz : 0);
  if (status != ARES_SUCCESS) {
    ddr_result(d, status, 0, NULL);
    return;
  }
  ares_send_nolock(ch, d->server,
                   ARES_SEND_FLAG_DDR | (d->ttl ? ARES_SEND_FLAG_NORETRY : 0),
                   question, ddr_result, d, NULL);
  ares_dns_record_destroy(question);
}

static unsigned int ddr_clamp_ttl(unsigned int ttl)
{
  if (ttl < DDR_MIN_TTL_SEC) {
    return DDR_MIN_TTL_SEC;
  }
  return ttl > DDR_MAX_TTL_SEC ? DDR_MAX_TTL_SEC : ttl;
}

static void ddr_result(void *arg, ares_status_t status, size_t timeouts,
                       const ares_dns_record_t *rec)
{
  ares_ddr_t    *d = arg;
  ares_server_t *s = d->server;
  ares_timeval_t now;
  const char    *alias = NULL;
  unsigned int   ttl;
  ares_bool_t    usable;
  (void)timeouts;

  if (!s || s->ddr_pending != d) {
    ares_free(d);
    return;
  }
  ares_tvnow(&now);
  if (d->ttl) {
    /* RFC 9462 section 4.2: require a reply on the authenticated stream. */
    if (status || !rec) {
      ddr_retire(s);
      goto failed;
    }
    s->ddr_active = ARES_TRUE;
    goto publish;
  }
  if (status || !rec || (ares_dns_record_get_flags(rec) & ARES_FLAG_TC)) {
    goto failed;
  }
  if (ares_dns_record_get_rcode(rec) != ARES_RCODE_NXDOMAIN) {
    if (ares_dns_record_get_rcode(rec) != ARES_RCODE_NOERROR ||
        ares_ddr_select(rec, &s->addr, &usable, &ttl, &alias)) {
      goto failed;
    }
    if (alias) {
      if (++d->aliases > DDR_MAX_ALIASES) {
        goto failed;
      }
      /* Count each alias from receipt, including time spent following
       * later aliases and confirming the service (RFC 9460 section 2.4.2). */
      ares_timeval_add(&now, (size_t)ddr_clamp_ttl(ttl) * 1000);
      if (d->aliases == 1 || ares_timedout(&d->alias_expires, &now)) {
        d->alias_expires = now;
      }
      ddr_send(d, alias);
      return;
    }
    if (usable) {
      d->ttl = ddr_clamp_ttl(ttl);
      /* All accepted records designate the same IP and port. A positive
       * refresh renews the existing designation without a second connection. */
      if (s->ddr_active) {
        goto publish;
      }
      ddr_send(d, DDR_NAME);
      return;
    }
  }
  ddr_retire(s);
publish:
  s->ddr_backoff_sec = 0;
  s->ddr_expires     = now;
  ares_timeval_add(&s->ddr_expires,
                   (d->ttl ? d->ttl : DDR_NEGATIVE_SEC) * 1000);
  if (d->ttl && d->aliases &&
      ares_timedout(&s->ddr_expires, &d->alias_expires)) {
    s->ddr_expires = d->alias_expires;
  }
  goto done;
failed:
  /* An incomplete refresh is not a withdrawal. The TLS backends also
   * surface verification failures as connection failures, so a failed
   * confirmation uses this delay rather than the RR lifetime (RFC 9462
   * section 4.2). */
  ddr_backoff(s, &now);
done:
  s->ddr_pending = NULL;
  ares_free(d);
  if (s->channel->sys_up) {
    ares_ddr_release(s, ARES_FALSE);
  }
}
#endif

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
  ares_bool_t     start = s->ddr_pending == NULL ? ARES_TRUE : ARES_FALSE;
  ares_bool_t     wait  = ARES_FALSE;

  if (!ch->sys_up || !(ch->flags & ARES_FLAG_DNS_DDR) || s->tls.use_tls ||
      (start && !ares_timedout(now, &s->ddr_expires))) {
    return ARES_FALSE;
  }
  if (start) {
    s->ddr_pending = ares_malloc_zero(sizeof(*s->ddr_pending));
    if (!s->ddr_pending) {
      ddr_backoff(s, now); /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_FALSE;   /* LCOV_EXCL_LINE: OutOfMemory */
    }
    s->ddr_pending->server = s;
    if (!s->ddr_expires.sec && !s->ddr_expires.usec) {
      size_t ms      = ares_metrics_server_timeout(s, now);
      s->ddr_expires = *now;
      ares_timeval_add(&s->ddr_expires,
                       ms < DDR_FIRST_WAIT_MS ? ms : DDR_FIRST_WAIT_MS);
    }
  }
  /* A retry retains its previous timeout. Never extend the initial wait
   * by switching resolvers. Park before send, which can fail synchronously. */
  if (!q) {
    wait = ARES_TRUE;
  } else if (!q->try_count && !q->timeout.sec && !q->timeout.usec &&
             !ares_timedout(now, &s->ddr_expires)) {
    q->timeout                 = s->ddr_expires;
    q->node_queries_by_timeout = ares_slist_insert(ch->queries_by_timeout, q);
    if (q->node_queries_by_timeout) {
      q->waiting = s;
      wait       = ARES_TRUE;
    }
  }
  if (start) {
    ddr_send(s->ddr_pending, DDR_NAME);
  }
  if (q && wait && ch->query_enqueue_cb) {
    ch->query_enqueue_cb(ch->query_enqueue_cb_data);
  }
  return wait;
#endif
}
