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

/*! Is every query ID on the channel held by an outstanding query?
 *
 *  \param[in] channel  Initialized channel
 *  \return ARES_TRUE if generate_unique_qid() would never return
 */
static ares_bool_t qids_exhausted(const ares_channel_t *channel)
{
  /* RFC 1035 section 4.1.1 gives the query ID 16 bits. */
  return (ares_htable_szvp_num_keys(channel->queries_by_qid) >= 65536)
           ? ARES_TRUE
           : ARES_FALSE;
}

/* https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00 */
static ares_status_t ares_apply_dns0x20(ares_channel_t *channel,
                                        ares_query_t   *query)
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

  status = ares_dns_record_query_get(query->query, 0, &name, NULL, NULL);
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

  ares_strcpy(dns0x20name, name, sizeof(dns0x20name));

  /* Fetch the minimum amount of random data we'd need for the string, which
   * is 1 bit per byte */
  total_bits     = ((len + 7) / 8) * 8;
  remaining_bits = total_bits;
  ares_rand_bytes(channel->rand_state, randdata, total_bits / 8);

  /* Randomly apply 0x20 to name */
  for (i = 0; i < len; i++) {
    char  *c = ARES_UNSAFE_BUFFERS(&dns0x20name[i]);
    size_t bit;

    /* Only apply 0x20 to alpha characters */
    if (!ares_isalpha(*c)) {
      continue;
    }

    /* coin flip */
    bit = total_bits - remaining_bits;
    if (ARES_UNSAFE_BUFFERS(randdata[bit / 8]) & (1 << (bit % 8))) {
      *c = (char)(*c | 0x20);                  /* Set 0x20 */
    } else {
      *c = (char)(((unsigned char)*c) & 0xDF); /* Unset 0x20 */
    }
    remaining_bits--;
  }

  /* Nothing to undo in the answer */
  if (ares_streq(dns0x20name, name)) {
    goto done;
  }

  query->orig_name = ares_strdup(name);
  if (query->orig_name == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_record_query_set_name(query->query, 0, dns0x20name);

done:
  return status;
}

ares_bool_t ares_channel_refuses_silently(const ares_channel_t *channel)
{
  return (!channel->sys_up && channel->in_shutdown_refusal) ? ARES_TRUE
                                                            : ARES_FALSE;
}

/* Allocate a transaction for a request, owned by the request from here on.
 * Allocating its list nodes too means every later outcome can end it like any
 * other, see ares_request_end_query().  Without memory for it, nothing can
 * carry an outcome to the continuation, so the request ends instead. */
static ares_query_t *ares_request_add_query(ares_request_t     *request,
                                            ares_request_step_t step,
                                            void               *step_arg)
{
  ares_channel_t *channel = request->channel;
  ares_query_t   *query;

  query = ares_malloc_zero(sizeof(ares_query_t));
  if (query == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  query->channel  = channel;
  query->request  = request;
  query->step     = step;
  query->step_arg = step_arg;

  query->node_request = ares_llist_insert_last(request->queries, query);
  if (query->node_request == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_free(query);
    goto fail;
    /* LCOV_EXCL_STOP */
  }

  /* Ending it with a continuation still to run moves this node, so it must
   * exist first. */
  query->node_all_queries = ares_llist_insert_last(channel->all_queries, query);
  if (query->node_all_queries == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return query;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  ares_request_complete(request, ARES_ENOMEM, 0, NULL);
  return NULL;
  /* LCOV_EXCL_STOP */
}

void ares_request_fail_query(ares_request_t *request, ares_status_t status,
                             ares_request_step_t step, void *step_arg)
{
  ares_query_t *query;

  /* See ares_request_send() */
  if (request->ended) {
    return;
  }

  query = ares_request_add_query(request, step, step_arg);
  if (query != NULL) {
    ares_request_end_query(query, status, NULL);
  }
}

/* Is an active slot free?  A query holds an ID in queries_by_qid exactly while
 * it is on the wire, including while it waits to be retried, so counting the
 * table's keys, less the recovery probes, counts the slots in use without
 * walking any list. */
static ares_bool_t ares_queue_slot_free(const ares_channel_t *channel)
{
  size_t active;

  if (channel->queue_max_active == 0) {
    return ARES_TRUE;
  }

  active =
    ares_htable_szvp_num_keys(channel->queries_by_qid) - channel->num_probes;
  return (active < channel->queue_max_active) ? ARES_TRUE : ARES_FALSE;
}

/* Every request that owns the transaction is active from here on.  Requests
 * join a waiting transaction in constant time each, so marking them all when
 * it goes on the wire costs no more than their joins did. */
static void ares_query_mark_active(const ares_query_t *query)
{
  ares_llist_node_t *node;

  if (query->share == NULL) {
    query->request->active = ARES_TRUE;
    return;
  }

  for (node = ares_llist_node_first(query->share->owners); node != NULL;
       node = ares_llist_node_next(node)) {
    ares_query_t *owner    = ares_llist_node_val(node);
    owner->request->active = ARES_TRUE;
  }
}

/* Put a transaction on the wire: give it a query ID that no query on the wire
 * holds, register it under that ID and send it.  It holds an active slot from
 * here until it ends, unless it is a recovery probe.  Its timeout starts with
 * the send. */
static ares_status_t ares_query_activate(ares_query_t   *query,
                                         ares_server_t  *server,
                                         unsigned short *qid)
{
  ares_channel_t *channel = query->channel;
  ares_timeval_t  now;
  ares_status_t   status;
  unsigned short  id;
  size_t          serial;

  /* RFC 1035 section 4.1.1 gives the query ID 16 bits.  Once every ID is held
   * by an outstanding query, generate_unique_qid() would never return. */
  if (qids_exhausted(channel)) {
    ares_request_end_query(query, ARES_ENOMEM, NULL);
    return ARES_ENOMEM;
  }
  id = generate_unique_qid(channel);

  query->qid    = id;
  query->serial = ++channel->query_serial;
  serial        = query->serial;
  ares_dns_record_set_id(query->query, id);

  /* Keep track of queries bucketed by qid, so we can process DNS
   * responses quickly.
   */
  if (!ares_htable_szvp_insert(channel->queries_by_qid, query->qid, query)) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_request_end_query(query, ARES_ENOMEM, NULL);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }
  if (query->probe) {
    channel->num_probes++;
  } else {
    ares_query_mark_active(query);
  }

  ares_tvnow(&now);

  /* Perform the first query action. */

  /* Sending opens and writes to connections and can mark a server down, both
   * of which notify, and can end the query.  This bracket keeps any
   * connection or server unlinked during the send readable until it returns.
   * It is never the outermost one: every public entry point that can get
   * here, and query processing, holds its own, so delivery waits until the
   * caller -- which may still be holding its own lookup state, as
   * ares_getaddrinfo() does -- has unwound too. */
  ares_deferred_cb_enter(channel);
  status = ares_send_query(server, query, &now);

  /* A failed try only records a retry.  A first send is not answer, timeout
   * or connection-close processing, so send this query's retries now.  The
   * caller then learns from ARES_ETIMEOUT, with no query ID, that every try
   * failed before the call returned.  Each of these tries counts against
   * try_count, so the loop ends.  Retries recorded for other queries, such as
   * those on a connection this send closed, wait for
   * ares_request_dispatch(). */
  while (status == ARES_SUCCESS && ares_query_is_live(channel, id, serial) &&
         ares_llist_node_parent(query->node_all_queries) == channel->retries) {
    ares_query_resend(query);
  }
  if (status == ARES_SUCCESS && !ares_query_is_live(channel, id, serial)) {
    status = ARES_ETIMEOUT;
  }
  ares_deferred_cb_leave(channel);

  if (status == ARES_SUCCESS && qid) {
    *qid = id;
  }

  return status;
}

static size_t ares_queue_num_waiting(const ares_channel_t *channel)
{
  return ares_llist_len(channel->queries_followup) +
         ares_llist_len(channel->queries_waiting);
}

/* A request that joins a transaction on the wire is active, as the requests
 * that already own it are.  The next transaction of an active request that
 * joins one waiting behind requests that have not started moves it ahead of
 * them, where it would have waited on its own.  Constant time. */
static void ares_query_joined(const ares_query_t *query)
{
  ares_channel_t *channel = query->channel;
  ares_query_t   *wire    = query->share->wire;

  if (wire->node_waiting == NULL) {
    query->request->active = ARES_TRUE;
    return;
  }

  /* Accepted limit: the transaction keeps this place if the active request
   * leaves it later, for example when that request ends with ARES_ENOMEM, so
   * the requests left in it stay ahead of earlier ones.  Moving it back would
   * need a walk over the owners each time one leaves. */
  if (query->request->active &&
      ares_llist_node_parent(wire->node_waiting) == channel->queries_waiting) {
    ares_llist_node_mvparent_last(wire->node_waiting,
                                  channel->queries_followup);
  }
}

ares_bool_t ares_request_can_promote(const ares_channel_t *channel)
{
  if (ares_queue_num_waiting(channel) == 0) {
    return ARES_FALSE;
  }
  return ares_queue_slot_free(channel);
}

void ares_request_promote(ares_channel_t *channel)
{
  ares_query_t *query = ares_llist_first_val(channel->queries_followup);

  if (query == NULL) {
    query = ares_llist_first_val(channel->queries_waiting);
  }

  ares_llist_node_destroy(query->node_waiting);
  query->node_waiting = NULL;

  /* Recovery probes never wait, so the query goes to the server that normal
   * selection picks, as it would have when it was submitted. */
  ares_query_activate(query, NULL, NULL);
}

ares_status_t ares_request_send(ares_request_t *request, ares_server_t *server,
                                ares_send_flags_t        flags,
                                const ares_dns_record_t *dnsrec,
                                ares_request_step_t step, void *step_arg,
                                unsigned short *qid)
{
  ares_channel_t    *channel = request->channel;
  ares_query_t      *query;
  ares_llist_t      *waiting;
  ares_timeval_t     now;
  ares_status_t      status;
  ares_dns_record_t *dnsrec_resp = NULL;
  ares_bool_t        joined;

  /* A composite lookup can start several transactions in one go, and sending
   * one runs the application's socket functions, which may call ares_cancel()
   * and end the request before the next is started. */
  if (request->ended) {
    return request->status;
  }

  query = ares_request_add_query(request, step, step_arg);
  if (query == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  ares_tvnow(&now);

  if (ares_slist_len(channel->servers) == 0) {
    status = ARES_ENOSERVER;
    goto fail;
  }

  /* Derive the cache key once, from the caller's request, and only when the
   * cache is actually on.  The send path may mutate query->query afterwards
   * -- the EDNS fallback strips its OPT record -- and a key derived from it
   * later would not match.  ares_init_options() always creates the cache
   * object, so a zero maximum TTL is what "off" means.
   *
   * Only QUERY responses are cached.  The other opcodes are not identified by
   * the question alone: an UPDATE (RFC 2136) also carries its prerequisites
   * and changes in the update section.  ares_free_query() releases the key. */
  if (channel->qcache_max_ttl > 0 &&
      ares_dns_record_get_opcode(dnsrec) == ARES_OPCODE_QUERY) {
    query->qcache_key = ares_qcache_calc_key(dnsrec);
    if (query->qcache_key == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  if (query->qcache_key != NULL && !(flags & ARES_SEND_FLAG_NOCACHE)) {
    /* Check query cache */
    status = ares_qcache_fetch(channel, &now, query->qcache_key, &dnsrec_resp);
    if (status != ARES_ENOTFOUND) {
      /* ARES_SUCCESS means we retrieved the cache, anything else is a critical
       * failure, all result in termination.  The query never goes on the
       * wire, so it takes no active slot and is not registered under an ID,
       * even when the queue is full.
       *
       * The cached record carries the ID of the original response; report
       * a unique ID instead, as the network path does.
       *
       * A cache hit is still answered when every ID is held by an outstanding
       * query; with that many in flight, many can be served from the cache.
       * It then gets a random ID that some outstanding query also holds.
       * That is harmless: a cache hit never enters queries_by_qid, so no
       * answer can be matched to it, and the record and *qid carry the same
       * ID. */
      if (dnsrec_resp != NULL) {
        unsigned short id = qids_exhausted(channel)
                              ? ares_generate_new_id(channel->rand_state)
                              : generate_unique_qid(channel);
        ares_dns_record_set_id(dnsrec_resp, id);
        if (qid) {
          *qid = id;
        }
      }
      ares_request_end_query(query, status, dnsrec_resp);
      return status;
    }
  }

  query->timeout.sec  = 0;
  query->timeout.usec = 0;
  query->using_tcp =
    (channel->flags & ARES_FLAG_USEVC) ? ARES_TRUE : ARES_FALSE;

  status = ares_dns_record_duplicate_ex(&query->query, dnsrec);
  if (status != ARES_SUCCESS) {
    /* Sometimes we might get a EBADRESP response from duplicate due to
     * the way it works (write and parse), rewrite it to EBADQUERY.  Reachable
     * without memory pressure -- a name that is not a valid hostname fails
     * the duplicate. */
    if (status == ARES_EBADRESP) {
      status = ARES_EBADQUERY;
    }
    goto fail;
  }

  /* Set before a join: it is the wish of this request, which
   * ares_query_retry_wanted() reads for every owner of a shared
   * transaction. */
  if (flags & ARES_SEND_FLAG_NORETRY) {
    query->no_retries = ARES_TRUE;
  }

  /* Join an identical transaction rather than send another.  DNS UPDATE
   * (RFC 2136) and the other opcodes change state or are not identified by
   * their question, so each must reach the server.  A recovery probe must
   * reach the server it names.  The key is taken before DNS 0x20 changes the
   * case of the name.  Thus all that share a transaction asked for the name in
   * the same case, which process_answer() restores in the one answer they
   * get. */
  if (channel->queue_merge && server == NULL &&
      ares_dns_record_get_opcode(dnsrec) == ARES_OPCODE_QUERY) {
    status = ares_query_merge(query, flags, &joined, qid);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    if (joined) {
      ares_query_joined(query);
      return ARES_SUCCESS;
    }
  }

  if (channel->flags & ARES_FLAG_DNS0x20 && !query->using_tcp) {
    status = ares_apply_dns0x20(channel, query);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* Initialize query status. */
  query->try_count = 0;

  query->error_status = ARES_SUCCESS;
  query->timeouts     = 0;

  /* Only ares_probe_failed_server() names a server.  A recovery probe runs
   * outside the queue limits, or a failed server could not return to
   * rotation while the channel is busy. */
  if (server != NULL) {
    query->probe = ARES_TRUE;
    return ares_query_activate(query, server, qid);
  }

  /* The next transaction of a request that is already active, such as its
   * next search domain, waits ahead of the requests that have not started, so
   * a lookup in progress does not wait behind the whole backlog at each step.
   * Follow-ups keep their own order. */
  waiting =
    request->active ? channel->queries_followup : channel->queries_waiting;

  /* Go on the wire at once only if nothing is waiting ahead, so waiting
   * queries are promoted in that order.  A follow-up only finds a free slot
   * with others waiting in the continuations that run before promotion. */
  if (ares_llist_len(channel->queries_followup) == 0 &&
      ares_llist_len(waiting) == 0 && ares_queue_slot_free(channel)) {
    return ares_query_activate(query, NULL, qid);
  }

  /* The queue is full.  Fail the request, not just this transaction: a
   * composite lookup would otherwise carry on with part of its answer. */
  if (channel->queue_max_pending != 0 &&
      ares_queue_num_waiting(channel) >= channel->queue_max_pending) {
    ares_request_complete(request, ARES_ENOMEM, 0, NULL);
    return ARES_ENOMEM;
  }

  query->node_waiting = ares_llist_insert_last(waiting, query);
  if (query->node_waiting == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_request_complete(request, ARES_ENOMEM, 0, NULL);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }

  return ARES_SUCCESS;

fail:
  /* The callback or continuation runs once the outermost call unwinds. */
  ares_request_end_query(query, status, NULL);
  return status;
}

ares_status_t ares_send_nolock(ares_channel_t *channel, ares_server_t *server,
                               ares_send_flags_t        flags,
                               const ares_dns_record_t *dnsrec,
                               ares_callback_dnsrec callback, void *arg,
                               unsigned short *qid)
{
  ares_request_t *request;
  ares_status_t   status;

  /* Start the request before anything else, so every outcome can be
   * delivered through the completion list. */
  status = ares_request_start(channel, callback, arg, &request);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Only ares_probe_failed_server() names a server.  No application started a
   * recovery probe, so it does not count as outstanding work. */
  if (server != NULL) {
    request->probe = ARES_TRUE;
    channel->num_probe_requests++;
  }

  return ares_request_send(request, server, flags, dnsrec, NULL, NULL, qid);
}

ares_status_t ares_send_dnsrec(ares_channel_t          *channel,
                               const ares_dns_record_t *dnsrec,
                               ares_callback_dnsrec callback, void *arg,
                               unsigned short *qid)
{
  ares_status_t status;

  if (qid != NULL) {
    *qid = 0;
  }

  if (channel == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ares_channel_lock_notify(channel);

  status = ares_send_nolock(channel, NULL, 0, dnsrec, callback, arg, qid);

  ares_channel_unlock_notify(channel);

  return status;
}

void ares_send(ares_channel_t *channel, const unsigned char *qbuf, int qlen,
               ares_callback callback, void *arg)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_status_t      status = ARES_EBADQUERY;
  void              *carg   = NULL;

  if (channel == NULL) {
    return;
  }

  /* Notifications raised along the way, and the callback of a request that
   * fails here, are delivered once this whole call has unwound.  The region
   * is also what lets ares_destroy() recognize a call from within a callback
   * and ignore it, including the one invoked inline below.  See
   * ares_channel_lock_notify(). */
  ares_channel_lock_notify(channel);

  /* Nothing would free carg */
  if (ares_channel_refuses_silently(channel)) {
    goto done;
  }

  /* Part of allocating the request: on failure it is reported inline, before
   * any channel state changes, as ares_send(3) documents. */
  carg = ares_dnsrec_convert_arg(callback, arg);
  if (carg == NULL) {
    callback(arg, ARES_ENOMEM, 0, NULL, 0); /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;                              /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Verify that the query is at least long enough to hold the header. */
  if (qlen >= HFIXEDSZ && qlen < (1 << 16)) {
    status = ares_dns_parse(qbuf, (size_t)qlen, 0, &dnsrec);
  }

  if (status == ARES_SUCCESS) {
    ares_send_nolock(channel, NULL, 0, dnsrec, ares_dnsrec_convert_cb, carg,
                     NULL);
  } else {
    ares_request_fail(channel, ares_dnsrec_convert_cb, carg, status);
  }

done:
  ares_channel_unlock_notify(channel);

  ares_dns_record_destroy(dnsrec);
}

ares_status_t ares_set_query_queue_options(ares_channel_t *channel,
                                           size_t          max_active,
                                           size_t          max_pending,
                                           ares_bool_t     merge)
{
  ares_status_t status = ARES_SUCCESS;

  /* With no active limit nothing ever waits, so a pending limit is a mistake
   * rather than a setting. */
  if (channel == NULL || (max_active == 0 && max_pending != 0)) {
    return ARES_EFORMERR;
  }

  ares_channel_lock(channel);

  /* Busy: an application request is outstanding, waiting ones and undelivered
   * completions included, or the channel is delivering notifications.  The
   * second covers the callback that is running, which no longer counts as
   * outstanding but has not returned. */
  if (ares_request_num_app(channel) != 0 || channel->deferred_cb_depth != 0) {
    status = ARES_EFORMERR;
    goto done;
  }

  channel->queue_max_active  = max_active;
  channel->queue_max_pending = max_pending;
  channel->queue_merge       = (merge == ARES_FALSE) ? ARES_FALSE : ARES_TRUE;

done:
  ares_channel_unlock(channel);
  return status;
}

ares_status_t ares_get_query_queue_options(const ares_channel_t *channel,
                                           size_t               *max_active,
                                           size_t               *max_pending,
                                           ares_bool_t          *merge)
{
  if (channel == NULL || max_active == NULL || max_pending == NULL ||
      merge == NULL) {
    return ARES_EFORMERR;
  }

  ares_channel_lock(channel);
  *max_active  = channel->queue_max_active;
  *max_pending = channel->queue_max_pending;
  *merge       = channel->queue_merge;
  ares_channel_unlock(channel);

  return ARES_SUCCESS;
}

size_t ares_queue_active_queries(const ares_channel_t *channel)
{
  size_t len;

  if (channel == NULL) {
    return 0;
  }

  ares_channel_lock(channel);

  /* A query leaves all_queries while it waits to be sent again or for its
   * continuation, and when its request ends before the callback has run. */
  len = ares_llist_len(channel->all_queries) +
        ares_llist_len(channel->retries) + ares_llist_len(channel->steps) +
        channel->num_undelivered;

  ares_channel_unlock(channel);

  return len;
}
