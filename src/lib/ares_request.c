/* MIT License
 *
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
#include <assert.h>

ares_request_t *ares_request_create(ares_channel_t      *channel,
                                    ares_callback_dnsrec callback, void *arg)
{
  ares_request_t *request = ares_malloc_zero(sizeof(*request));

  if (request == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  request->channel  = channel;
  request->id       = channel->next_request_id;
  request->callback = callback;
  request->arg      = arg;

  request->queries = ares_llist_create(NULL);
  if (request->queries == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Allocate the node now: completing the request only moves it to the
   * completion list, so delivering a result can never fail for lack of
   * memory. */
  request->node = ares_llist_insert_last(channel->requests, request);
  if (request->node == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (!ares_htable_u64vp_insert(channel->requests_by_id, request->id,
                                request)) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Only advance once the ID is registered.  The counter never goes back, so
   * an ID is never handed out twice. */
  channel->next_request_id++;
  return request;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  ares_llist_node_claim(request->node);
  ares_llist_destroy(request->queries);
  ares_free(request);
  return NULL;
  /* LCOV_EXCL_STOP */
}

ares_status_t ares_request_start(ares_channel_t      *channel,
                                 ares_callback_dnsrec callback, void *arg,
                                 ares_request_t **request)
{
  *request = NULL;

  /* A request made from inside a refusal notification is refused without
   * another one, as ares_destroy(3) documents.  An application whose callback
   * starts a replacement lookup on every invocation would otherwise never
   * stop. */
  if (ares_channel_refuses_silently(channel)) {
    return ARES_EDESTRUCTION;
  }

  /* If even the request cannot be allocated there is nothing to defer the
   * callback with.  Report it now, before any channel state has changed, as
   * ares_send(3) and ares_query(3) document. */
  *request = ares_request_create(channel, callback, arg);
  if (*request == NULL) {
    callback(arg, ARES_ENOMEM, 0, NULL); /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM;                  /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* ares_destroy(3) documents that a callback must not add new requests to a
   * channel being destroyed.  Refuse it, but still notify: ARES_EDESTRUCTION
   * is documented in ares_query(3), ares_send(3), ares_search(3) and
   * ares_getaddrinfo(3) as a status delivered to the callback, and every
   * caller frees its own context from there. */
  if (!channel->sys_up) {
    (*request)->shutdown_refusal = ARES_TRUE;
    ares_request_complete(*request, ARES_EDESTRUCTION, 0, NULL);
    *request = NULL;
    return ARES_EDESTRUCTION;
  }

  return ARES_SUCCESS;
}

ares_status_t ares_request_fail(ares_channel_t      *channel,
                                ares_callback_dnsrec callback, void *arg,
                                ares_status_t status)
{
  ares_request_t *request;
  ares_status_t   start_status;

  start_status = ares_request_start(channel, callback, arg, &request);
  if (start_status != ARES_SUCCESS) {
    return start_status;
  }

  ares_request_complete(request, status, 0, NULL);
  return status;
}

ares_request_t *ares_request_find(const ares_channel_t *channel,
                                  ares_uint64_t         id)
{
  return ares_htable_u64vp_get_direct(channel->requests_by_id, id);
}

size_t ares_request_num_app(const ares_channel_t *channel)
{
  /* A request leaves the table when it ends, before its callback runs, and
   * waits in the completion list until then. */
  return ares_htable_u64vp_num_keys(channel->requests_by_id) +
         ares_llist_len(channel->completions) - channel->num_probe_requests;
}

/* Release a response: free it, or drop a reference to the share that owns it
 * and free the share with the last one. */
static void ares_response_release(ares_dns_record_t  *dnsrec,
                                  ares_query_share_t *share)
{
  if (share == NULL) {
    ares_dns_record_destroy(dnsrec);
    return;
  }

  share->refs--;
  if (share->refs > 0) {
    return;
  }

  ares_dns_record_destroy(share->dnsrec);
  ares_llist_destroy(share->owners);
  ares_free(share);
}

/* Queries of a request that ends which ares_queue_active_queries() goes on
 * counting until the callback of the request runs.  Callbacks run after all
 * processing is done, so without this a callback would not see the queries
 * whose results are still to be delivered. */
static size_t ares_request_num_undelivered(const ares_request_t *request,
                                           ares_status_t         status)
{
  /* ares_cancel() ends every query before the first callback runs */
  if (status == ARES_ECANCELLED) {
    return 0;
  }

  /* ares_destroy() ends the queries one lookup at a time.  A lookup refused
   * during it has none. */
  if (status == ARES_EDESTRUCTION) {
    return ares_llist_len(request->queries);
  }

  /* The query that decided the result.  A lookup that never sent a query, such
   * as one answered from the cache, has none. */
  return (request->active || request->probe) ? 1 : 0;
}

/* See ares_request_complete().  The response is owned by the request, or, if
 * share is set, borrowed from the share, whose reference the request takes. */
static void ares_request_finish(ares_request_t *request, ares_status_t status,
                                size_t timeouts, ares_dns_record_t *dnsrec,
                                ares_query_share_t *share)
{
  ares_channel_t    *channel = request->channel;
  ares_llist_node_t *node;

  /* Only a region delivers the completion list.  Outside one the callback
   * would wait for some later, unrelated call. */
  assert(channel->deferred_cb_depth > 0);
  assert(!request->ended);
  request->ended = ARES_TRUE;

  /* The table does not own the request, and an ID is never reused, so removing
   * by ID cannot evict a different request.  Removed now rather than when the
   * callback runs: the request has ended, so a lookup of its ID is a miss. */
  ares_htable_u64vp_remove(channel->requests_by_id, request->id);

  request->num_undelivered  = ares_request_num_undelivered(request, status);
  channel->num_undelivered += request->num_undelivered;

  /* Nothing reads the transactions after this point, so none outlives the
   * request.  Freeing one also unlinks it from every lookup structure, so
   * nothing can end it again, and drops it from ares_channel_t.steps if its
   * continuation has not run yet.  A transaction shared with other requests
   * goes on for them. */
  while ((node = ares_llist_node_first(request->queries)) != NULL) {
    ares_free_query(ares_llist_node_val(node));
  }

  request->status   = status;
  request->timeouts = timeouts;
  request->dnsrec   = dnsrec;
  request->share    = share;
  ares_llist_node_mvparent_last(request->node, channel->completions);
}

void ares_request_complete(ares_request_t *request, ares_status_t status,
                           size_t timeouts, ares_dns_record_t *dnsrec)
{
  ares_request_finish(request, status, timeouts, dnsrec, NULL);
}

void ares_request_complete_step(ares_request_t *request, ares_status_t status,
                                size_t timeouts)
{
  ares_channel_t     *channel = request->channel;
  ares_dns_record_t  *dnsrec  = channel->step_dnsrec;
  ares_query_share_t *share   = channel->step_share;

  /* The request holds the response from here on, see
   * ares_request_run_step() */
  channel->step_dnsrec = NULL;
  channel->step_share  = NULL;
  ares_request_finish(request, status, timeouts, dnsrec, share);
}

/* End the part of a transaction that belongs to one request: its request, or
 * its continuation.  The response is owned, or borrowed from query->share,
 * whose reference goes with it. */
static void ares_query_end_owner(ares_query_t *query, ares_status_t status,
                                 ares_dns_record_t *dnsrec)
{
  ares_channel_t     *channel = query->channel;
  ares_query_share_t *share   = query->share;

  if (query->step == NULL) {
    /* The request takes the reference, so freeing the query does not drop
     * it */
    query->share = NULL;
    ares_request_finish(query->request, status, query->timeouts, dnsrec, share);
    return;
  }

  /* The request goes on.  Its continuation decides what comes next, but not
   * from here, in the middle of processing: take the query off the wire and
   * queue it.  Moving the node it already has never allocates. */
  ares_detach_query(query);
  query->step_status = status;
  query->step_dnsrec = dnsrec;
  ares_llist_node_mvparent_last(query->node_all_queries, channel->steps);
}

void ares_request_end_query(ares_query_t *query, ares_status_t status,
                            ares_dns_record_t *dnsrec)
{
  ares_query_share_t *share = query->share;
  ares_llist_node_t  *node;
  size_t              timeouts;

  assert(query->channel->deferred_cb_depth > 0);

  if (share == NULL) {
    ares_query_end_owner(query, status, dnsrec);
    return;
  }

  /* Only the query on the wire of a shared transaction is ever processed */
  assert(share->wire == query);

  /* Every owner gets the outcome of the transaction.  Take it off the wire
   * first, so nothing can join or end it again, and keep the response in the
   * share, which frees it once the last owner is done with it.  Ending an
   * owner can free the wire query, when its request ends, so read what is
   * still needed now. */
  ares_detach_query(query);
  share->wire   = NULL;
  share->dnsrec = dnsrec;
  timeouts      = query->timeouts;

  /* Ending an owner never runs application code.  Ending its request frees
   * the other queries of that request, and any of them that owns this share
   * leaves it, so take the first owner afresh each time. */
  while ((node = ares_llist_node_first(share->owners)) != NULL) {
    ares_query_t *owner = ares_llist_node_claim(node);

    owner->node_share = NULL;
    owner->timeouts   = timeouts;
    ares_query_end_owner(owner, status, dnsrec);
  }
}

/* Give the ownership that wire holds to keeper, and keeper's ownership to wire,
 * so the transaction, its query ID and its place in every list stay with wire.
 * Only the fields that belong to an owner move.  Never allocates. */
static void ares_query_handover(ares_query_t *wire, ares_query_t *keeper)
{
  ares_request_t     *request      = wire->request;
  ares_request_step_t step         = wire->step;
  void               *step_arg     = wire->step_arg;
  ares_bool_t         no_retries   = wire->no_retries;
  ares_llist_node_t  *node_request = wire->node_request;
  ares_llist_node_t  *node_share   = wire->node_share;

  wire->request      = keeper->request;
  wire->step         = keeper->step;
  wire->step_arg     = keeper->step_arg;
  wire->no_retries   = keeper->no_retries;
  wire->node_request = keeper->node_request;
  wire->node_share   = keeper->node_share;
  ares_llist_node_replace(wire->node_request, wire);
  ares_llist_node_replace(wire->node_share, wire);

  keeper->request      = request;
  keeper->step         = step;
  keeper->step_arg     = step_arg;
  keeper->no_retries   = no_retries;
  keeper->node_request = node_request;
  keeper->node_share   = node_share;
  ares_llist_node_replace(keeper->node_request, keeper);
  ares_llist_node_replace(keeper->node_share, keeper);
}

ares_query_t *ares_query_share_leave(ares_query_t *query)
{
  ares_query_share_t *share = query->share;

  if (share == NULL) {
    return query;
  }

  /* The others keep the transaction.  The owner that joined first takes over
   * the wire query, and the query that held its ownership leaves instead. */
  if (share->wire == query && ares_llist_len(share->owners) > 1) {
    ares_query_t *keeper = ares_llist_first_val(share->owners);

    if (keeper == query) {
      keeper = ares_llist_node_val(ares_llist_node_next(query->node_share));
    }
    ares_query_handover(query, keeper);
    query = keeper;
  }

  /* The last owner leaves with the wire query, which the caller frees */
  if (share->wire == query) {
    share->wire = NULL;
  }

  ares_llist_node_destroy(query->node_share);
  query->node_share = NULL;
  query->share      = NULL;
  /* A response kept for a continuation that will not run is the share's */
  query->step_dnsrec = NULL;
  ares_response_release(NULL, share);
  return query;
}

ares_bool_t ares_query_retry_wanted(ares_query_t *query)
{
  ares_query_share_t *share  = query->share;
  ares_query_t       *keeper = NULL;
  ares_llist_node_t  *node;
  ares_status_t       status;

  if (share == NULL) {
    return query->no_retries ? ARES_FALSE : ARES_TRUE;
  }

  for (node = ares_llist_node_first(share->owners); node != NULL;
       node = ares_llist_node_next(node)) {
    ares_query_t *owner = ares_llist_node_val(node);
    if (!owner->no_retries) {
      keeper = owner;
      break;
    }
  }

  /* No owner wants a retry: the transaction ends for all of them */
  if (keeper == NULL) {
    return ARES_FALSE;
  }

  /* The wire query must stay with an owner that keeps the transaction */
  if (query->no_retries) {
    ares_query_handover(query, keeper);
  }

  /* The others end now with the error, as their own transaction would have.
   * The response that failed the try stays with the transaction: it is not
   * the share's, and the share has none yet.  Ending one can end its request,
   * which frees that request's other queries, so search from the first owner
   * each time.  The wire query wants retries, so it is never one of them. */
  status =
    (query->error_status != ARES_SUCCESS) ? query->error_status : ARES_ETIMEOUT;
  for (;;) {
    ares_query_t *owner = NULL;

    for (node = ares_llist_node_first(share->owners); node != NULL;
         node = ares_llist_node_next(node)) {
      owner = ares_llist_node_val(node);
      if (owner->no_retries) {
        break;
      }
    }
    if (node == NULL) {
      break;
    }

    ares_query_share_leave(owner);
    owner->timeouts = query->timeouts;
    ares_request_end_query(owner, status, NULL);
  }

  return ARES_TRUE;
}

/* Make query an owner of leader's transaction.  The share is allocated on the
 * first join, so nothing later needs memory.  On failure leader is
 * unchanged. */
static ares_status_t ares_query_join(ares_query_t *leader, ares_query_t *query)
{
  ares_query_share_t *share = leader->share;
  ares_llist_node_t  *node;

  if (share == NULL) {
    share = ares_malloc_zero(sizeof(*share));
    if (share == NULL) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    share->owners = ares_llist_create(NULL);
    if (share->owners == NULL) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    leader->node_share = ares_llist_insert_last(share->owners, leader);
    if (leader->node_share == NULL) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    share->wire = leader;
    share->refs = 1;
  }

  node = ares_llist_insert_last(share->owners, query);
  if (node == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  leader->share     = share;
  query->share      = share;
  query->node_share = node;
  share->refs++;

  /* Only the wire query is ever sent */
  ares_dns_record_destroy(query->query);
  query->query = NULL;
  return ARES_SUCCESS;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  if (leader->share == NULL) {
    leader->node_share = NULL;
    ares_llist_destroy(share->owners);
    ares_free(share);
  }
  return ARES_ENOMEM;
  /* LCOV_EXCL_STOP */
}

ares_status_t ares_query_merge(ares_query_t *query, ares_send_flags_t flags,
                               ares_bool_t *joined, unsigned short *qid)
{
  ares_channel_t *channel = query->channel;
  ares_buf_t     *buf     = NULL;
  unsigned char  *key     = NULL;
  size_t          key_len = 0;
  ares_query_t   *leader;
  ares_status_t   status;

  *joined = ARES_FALSE;

  buf = ares_buf_create();
  if (buf == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* A fixed width keeps the fields that follow at the same place in every
   * key */
  status = ares_buf_append_num_hex(buf, channel->merge_generation,
                                   sizeof(channel->merge_generation) * 2);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_be32(buf, (unsigned int)flags);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Everything the caller wrote goes in except the query ID, which
   * ares_query_activate() replaces with a fresh one anyway (RFC 1035 section
   * 4.1.1): header flags, every section, EDNS (RFC 6891) and the case of the
   * name. */
  ares_dns_record_set_id(query->query, 0);
  status = ares_dns_write_buf(query->query, buf);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  key = ares_buf_finish_bin(buf, &key_len);
  buf = NULL;
  if (key == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  leader =
    ares_htable_binvp_get_direct(channel->queries_by_merge_key, key, key_len);
  if (leader == NULL) {
    /* Joinable until it ends or is freed, see ares_detach_query() */
    if (!ares_htable_binvp_insert(channel->queries_by_merge_key, key, key_len,
                                  query)) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
    query->merge_key     = key;
    query->merge_key_len = key_len;
    key                  = NULL;
    goto done;
  }

  status = ares_query_join(leader, query);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  *joined = ARES_TRUE;

  /* A waiting transaction has no query ID yet */
  if (qid != NULL && leader->node_waiting == NULL) {
    *qid = leader->qid;
  }

done:
  ares_buf_destroy(buf);
  ares_free(key);
  return status;
}

static void ares_request_run_step(ares_query_t *query)
{
  ares_channel_t     *channel  = query->channel;
  ares_request_step_t step     = query->step;
  void               *arg      = query->step_arg;
  ares_status_t       status   = query->step_status;
  size_t              timeouts = query->timeouts;

  /* Continuations run one at a time, from the dispatch loop only */
  assert(channel->step_dnsrec == NULL && channel->step_share == NULL);

  /* The response is held here while the continuation runs, which may hand it
   * to its request, see ares_request_complete_step(). */
  channel->step_dnsrec = query->step_dnsrec;
  channel->step_share  = query->share;
  query->step_dnsrec   = NULL;
  query->share         = NULL;

  /* The query is done, and the continuation may end the request, which frees
   * whatever transactions it still owns.  Free this one first, so neither can
   * reach it.  Its request has not ended: ending it would have freed this
   * query and dropped it from the list. */
  ares_free_query(query);

  step(arg, status, timeouts, channel->step_dnsrec);

  ares_response_release(channel->step_dnsrec, channel->step_share);
  channel->step_dnsrec = NULL;
  channel->step_share  = NULL;
}

void ares_request_dispatch(ares_channel_t *channel)
{
  ares_llist_node_t *node;

  if (ares_llist_len(channel->retries) == 0 &&
      ares_llist_len(channel->steps) == 0 &&
      ares_llist_len(channel->completions) == 0 &&
      !ares_request_can_promote(channel)) {
    return;
  }

  /* Re-read the heads each time: a retry, a continuation, a callback or a
   * promotion may queue more, and it is appended to these same lists.  It runs
   * in this loop rather than in a nested one, so the stack does not grow.
   *
   * Retries go first.  Answer, timeout and connection-close processing only
   * recorded them, and this is the first point at which none of it is under
   * way.  Their queries still hold their query IDs and active slots, so they
   * go out again in the call that recorded them, before any callback runs and
   * ahead of any waiting query.
   *
   * Continuations go next.  They only advance lookups that have not ended,
   * so each lookup sends its next transaction, or ends, before the callbacks
   * queued with it run.
   *
   * Waiting queries are promoted last, once every callback has run, so a
   * callback that cancels them does so before they reach the wire.  This is
   * the only place a waiting query is sent: answer, timeout and
   * connection-close processing have unwound by now. */
  for (;;) {
    ares_request_t *request;

    node = ares_llist_node_first(channel->retries);
    if (node != NULL) {
      ares_query_resend(ares_llist_node_val(node));
      continue;
    }

    node = ares_llist_node_first(channel->steps);
    if (node != NULL) {
      ares_request_run_step(ares_llist_node_val(node));
      continue;
    }

    node = ares_llist_node_first(channel->completions);
    if (node == NULL) {
      if (!ares_request_can_promote(channel)) {
        break;
      }
      ares_request_promote(channel);
      continue;
    }
    request                   = ares_llist_node_claim(node);
    channel->num_undelivered -= request->num_undelivered;
    if (request->probe) {
      channel->num_probe_requests--;
    }

    /* ares_destroy(3): a request made from inside a refusal notification is
     * refused without another one. */
    channel->in_shutdown_refusal = request->shutdown_refusal;
    request->callback(request->arg, request->status, request->timeouts,
                      request->dnsrec);
    channel->in_shutdown_refusal = ARES_FALSE;

    ares_response_release(request->dnsrec, request->share);
    ares_llist_destroy(request->queries);
    ares_free(request);
  }

  /* Wake ares_queue_wait_empty() only now that the callbacks have run.  One of
   * them may have started a new request, which keeps the queue busy.  Every
   * request leaves the count in this loop, when its completion is taken off
   * the list, so this is the only place the count can reach zero. */
  ares_queue_notify_empty(channel);
}
