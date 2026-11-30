/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
 * Copyright (c) The c-ares project and its contributors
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
#include "ares_nameser.h"

static unsigned short generate_unique_qid(ares_channel_t *channel)
{
  unsigned short id;

  do {
    id = ares_generate_new_id(channel->rand_state);
  } while (ares_htable_szvp_get(channel->queries_by_qid, id, NULL));

  return id;
}

/* https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00 */
static ares_status_t ares_apply_dns0x20(ares_channel_t    *channel,
                                        ares_dns_record_t *dnsrec)
{
  ares_status_t status = ARES_SUCCESS;
  const char   *name   = NULL;
  /* A name is at most 255 octets on the wire, but its presentation form
   * escapes each non-printable/reserved octet as "\DDD" (4 chars), so a valid
   * name can require up to ~4 bytes per octet here. */
  char          dns0x20name[ARES_MAX_NAME_ESCAPED_LEN + 1];
  unsigned char randdata[(ARES_MAX_NAME_ESCAPED_LEN + 8) / 8];
  size_t        len;
  size_t        remaining_bits;
  size_t        total_bits;
  size_t        i;

  status = ares_dns_record_query_get(dnsrec, 0, &name, NULL, NULL);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  len = ares_strlen(name);
  if (len == 0) {
    return ARES_SUCCESS;
  }

  if (len >= sizeof(dns0x20name)) {
    status = ARES_EBADNAME;
    goto done;
  }

  memset(dns0x20name, 0, sizeof(dns0x20name));

  /* Fetch the minimum amount of random data we'd need for the string, which
   * is 1 bit per byte */
  total_bits     = ((len + 7) / 8) * 8;
  remaining_bits = total_bits;
  ares_rand_bytes(channel->rand_state, randdata, total_bits / 8);

  /* Randomly apply 0x20 to name */
  for (i = 0; i < len; i++) {
    size_t bit;

    /* Only apply 0x20 to alpha characters */
    if (!ares_isalpha(name[i])) {
      dns0x20name[i] = name[i];
      continue;
    }

    /* coin flip */
    bit = total_bits - remaining_bits;
    if (randdata[bit / 8] & (1 << (bit % 8))) {
      dns0x20name[i] = name[i] | 0x20;                          /* Set 0x20 */
    } else {
      dns0x20name[i] = (char)(((unsigned char)name[i]) & 0xDF); /* Unset 0x20 */
    }
    remaining_bits--;
  }

  status = ares_dns_record_query_set_name(dnsrec, 0, dns0x20name);

done:
  return status;
}

ares_status_t ares_send_nolock(ares_channel_t *channel, ares_server_t *server,
                               ares_send_flags_t        flags,
                               const ares_dns_record_t *dnsrec,
                               ares_callback_dnsrec callback, void *arg,
                               unsigned short *qid)
{
  ares_query_t      *query;
  ares_timeval_t     now;
  ares_status_t      status;
  unsigned short     id          = generate_unique_qid(channel);
  ares_dns_record_t *dnsrec_resp = NULL;
  char              *qcache_key  = NULL;

  /* A channel being destroyed accepts no new queries.  ares_destroy(3)
   * documents that a callback must not add new requests to a channel being
   * destroyed.  Refuse it, but still notify: ARES_EDESTRUCTION is documented
   * in ares_query(3), ares_send(3), ares_search(3) and ares_getaddrinfo(3) as
   * a status delivered to the callback, and every caller frees its own
   * context from there.
   *
   * Not notified if we are already inside such a notification: an application
   * whose callback starts a replacement lookup on every invocation would
   * otherwise re-enter here from within the callback without bound and
   * exhaust the stack.  At that depth it is already past the contract
   * ares_destroy(3) documents. */
  if (!channel->sys_up) {
    if (!channel->in_shutdown_refusal) {
      channel->in_shutdown_refusal = ARES_TRUE;
      callback(arg, ARES_EDESTRUCTION, 0, NULL);
      channel->in_shutdown_refusal = ARES_FALSE;
    }
    return ARES_EDESTRUCTION;
  }

  ares_tvnow(&now);

  if (ares_slist_len(channel->servers) == 0) {
    callback(arg, ARES_ENOSERVER, 0, NULL);
    return ARES_ENOSERVER;
  }

  /* Derive the cache key once, from the caller's request, and only when the
   * cache is actually on.  The send path may mutate query->query afterwards
   * -- the EDNS fallback strips its OPT record -- and a key derived from it
   * later would not match.  ares_init_options() always creates the cache
   * object, so a zero maximum TTL is what "off" means.
   *
   * Only QUERY responses are cached.  The other opcodes are not identified by
   * the question alone: an UPDATE (RFC 2136) also carries its prerequisites
   * and changes in the update section. */
  if (channel->qcache_max_ttl > 0 &&
      ares_dns_record_get_opcode(dnsrec) == ARES_OPCODE_QUERY) {
    qcache_key = ares_qcache_calc_key(dnsrec);
    if (qcache_key == NULL) {
      callback(arg, ARES_ENOMEM, 0, NULL); /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_ENOMEM;                  /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* Check query cache.  A hit is not delivered here: it becomes a query like
   * any other and is completed below, through the deferred delivery point. */
  if (qcache_key != NULL && !(flags & ARES_SEND_FLAG_NOCACHE)) {
    if (ares_qcache_fetch(channel, &now, qcache_key, &dnsrec_resp) !=
        ARES_SUCCESS) {
      dnsrec_resp = NULL;
    }
  }

  /* Allocate space for query and allocated fields. */
  query = ares_malloc(sizeof(ares_query_t));
  if (!query) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_free(qcache_key);
    ares_dns_record_destroy(dnsrec_resp);
    callback(arg, ARES_ENOMEM, 0, NULL);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }
  memset(query, 0, sizeof(*query));

  /* The query adopts the cached answer; ares_free_query() releases it. */
  query->qcache_resp = dnsrec_resp;
  dnsrec_resp        = NULL;

  query->channel      = channel;
  query->qid          = id;
  query->serial       = ++channel->query_serial;
  query->timeout.sec  = 0;
  query->timeout.usec = 0;
  query->using_tcp =
    (channel->flags & ARES_FLAG_USEVC) ? ARES_TRUE : ARES_FALSE;

  /* Duplicate Query */
  /* The query adopts the key derived above; ares_free_query() releases it. */
  query->qcache_key = qcache_key;
  qcache_key        = NULL;

  if (query->qcache_resp != NULL) {
    /* A cached answer still carries the id of the response it was stored
     * from.  Give it this query's id, as a network answer matched to it would
     * have: callers such as ares_getaddrinfo() tell their queries apart by it.
     *
     * A cache hit is never put on the wire, so it needs no copy of the request
     * and no DNS 0x20 case randomization: query->query stays NULL. */
    ares_dns_record_set_id(query->qcache_resp, id);
  } else {
    status = ares_dns_record_duplicate_ex(&query->query, dnsrec);
    if (status != ARES_SUCCESS) {
      /* Sometimes we might get a EBADRESP response from duplicate due to
       * the way it works (write and parse), rewrite it to EBADQUERY. */
      if (status == ARES_EBADRESP) {
        status = ARES_EBADQUERY;
      }
      /* ares_free_query() rather than ares_free(): the query was zeroed
       * above, so detaching finds every node NULL and the qid not yet
       * registered, and it also releases qcache_key.  Reachable without
       * memory pressure -- a name that is not a valid hostname fails the
       * duplicate. */
      ares_free_query(query);
      callback(arg, status, 0, NULL);
      return status;
    }

    ares_dns_record_set_id(query->query, id);
  }

  if (query->query != NULL && channel->flags & ARES_FLAG_DNS0x20 &&
      !query->using_tcp) {
    status = ares_apply_dns0x20(channel, query->query);
    if (status != ARES_SUCCESS) {
      /* LCOV_EXCL_START: OutOfMemory */
      callback(arg, status, 0, NULL);
      ares_free_query(query);
      return status;
      /* LCOV_EXCL_STOP */
    }
  }

  /* Fill in query arguments. */
  query->callback = callback;
  query->arg      = arg;

  /* Initialize query status. */
  query->try_count = 0;

  if (flags & ARES_SEND_FLAG_NORETRY) {
    query->no_retries = ARES_TRUE;
  }

  query->error_status = ARES_SUCCESS;
  query->timeouts     = 0;

  /* Initialize our list nodes. */
  query->node_queries_by_timeout = NULL;
  query->node_queries_to_conn    = NULL;

  /* Chain the query into the list of all queries. */
  query->node_all_queries = ares_llist_insert_last(channel->all_queries, query);
  if (query->node_all_queries == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    callback(arg, ARES_ENOMEM, 0, NULL);
    ares_free_query(query);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }

  /* Keep track of queries bucketed by qid, so we can process DNS
   * responses quickly.
   */
  if (!ares_htable_szvp_insert(channel->queries_by_qid, query->qid, query)) {
    /* LCOV_EXCL_START: OutOfMemory */
    /* The query is already chained into all_queries, so a reentrant
     * ares_cancel() from the callback below would find it, run the
     * application callback a second time for one lookup, and free it -- and
     * the ares_free_query() here would then double-free.  Same ordering as
     * ares_cancel() and ares_destroy(): unlink first, notify second. */
    ares_detach_query(query);
    callback(arg, ARES_ENOMEM, 0, NULL);
    ares_free_query(query);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }

  /* Answered from the cache.  Rather than calling back from here, queue the
   * completion for the outermost ares_deferred_cb_leave() -- the public call
   * that got us here, or the processing that ran the callback that did --
   * exactly as a fast network answer would be.  Calling back from here let a
   * lookup walking a fully cached search list recurse once per name, and
   * ran the callback before *qid below was written.
   *
   * The query is already in all_queries and queries_by_qid, so until then
   * ares_cancel() and ares_destroy() end it like any in-flight query, and
   * ares_queue_active_queries() counts it.  This is the last allocation;
   * once it succeeds, nothing below can fail. */
  if (query->qcache_resp != NULL) {
    query->node_qcache_pending =
      ares_llist_insert_last(channel->qcache_pending, query);
    if (query->node_qcache_pending == NULL) {
      /* LCOV_EXCL_START: OutOfMemory */
      ares_detach_query(query);
      callback(arg, ARES_ENOMEM, 0, NULL);
      ares_free_query(query);
      return ARES_ENOMEM;
      /* LCOV_EXCL_STOP */
    }

    if (qid) {
      *qid = id;
    }
    return ARES_SUCCESS;
  }

  /* Perform the first query action. */

  /* Sending opens and writes to connections and can mark a server down, both
   * of which notify.  This bracket keeps any connection or server unlinked
   * during the send readable until it returns.  It is never the outermost
   * one: every public entry point that can get here, and query processing,
   * holds its own, so delivery waits until the caller -- which may still be
   * holding its own lookup state, as ares_getaddrinfo() does -- has unwound
   * too. */
  ares_deferred_cb_enter(channel);
  status = ares_send_query(server, query, &now);
  ares_deferred_cb_leave(channel);

  if (status == ARES_SUCCESS && qid) {
    *qid = id;
  }

  return status;
}

ares_status_t ares_send_dnsrec(ares_channel_t          *channel,
                               const ares_dns_record_t *dnsrec,
                               ares_callback_dnsrec callback, void *arg,
                               unsigned short *qid)
{
  ares_status_t status;

  if (channel == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ares_channel_lock(channel);
  /* Notifications raised along the way are delivered once this whole call
   * has unwound, not from inside the internals it runs.  See
   * ares_deferred_cb_enter(). */
  ares_deferred_cb_enter(channel);

  status = ares_send_nolock(channel, NULL, 0, dnsrec, callback, arg, qid);

  ares_deferred_cb_leave(channel);
  ares_channel_unlock(channel);

  return status;
}

void ares_send(ares_channel_t *channel, const unsigned char *qbuf, int qlen,
               ares_callback callback, void *arg)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_status_t      status;
  void              *carg = NULL;

  if (channel == NULL) {
    return;
  }

  /* Verify that the query is at least long enough to hold the header. */
  if (qlen < HFIXEDSZ || qlen >= (1 << 16)) {
    callback(arg, ARES_EBADQUERY, 0, NULL, 0);
    return;
  }

  status = ares_dns_parse(qbuf, (size_t)qlen, 0, &dnsrec);
  if (status != ARES_SUCCESS) {
    callback(arg, (int)status, 0, NULL, 0);
    return;
  }

  carg = ares_dnsrec_convert_arg(callback, arg);
  if (carg == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    status = ARES_ENOMEM;
    ares_dns_record_destroy(dnsrec);
    callback(arg, (int)status, 0, NULL, 0);
    return;
    /* LCOV_EXCL_STOP */
  }

  ares_send_dnsrec(channel, dnsrec, ares_dnsrec_convert_cb, carg, NULL);

  ares_dns_record_destroy(dnsrec);
}

size_t ares_queue_active_queries(const ares_channel_t *channel)
{
  size_t len;

  if (channel == NULL) {
    return 0;
  }

  ares_channel_lock(channel);

  len = ares_llist_len(channel->all_queries);

  ares_channel_unlock(channel);

  return len;
}
