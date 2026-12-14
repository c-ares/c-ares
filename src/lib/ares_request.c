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

  /* Allocate the node now: completing the request only moves it to the
   * completion list, so delivering a result can never fail for lack of
   * memory. */
  request->node = ares_llist_insert_last(channel->requests, request);
  if (request->node == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_free(request);
    return NULL;
    /* LCOV_EXCL_STOP */
  }

  if (!ares_htable_u64vp_insert(channel->requests_by_id, request->id,
                                request)) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_llist_node_claim(request->node);
    ares_free(request);
    return NULL;
    /* LCOV_EXCL_STOP */
  }

  /* Only advance once the ID is registered.  The counter never goes back, so
   * an ID is never handed out twice. */
  channel->next_request_id++;
  return request;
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

void ares_request_complete(ares_request_t *request, ares_status_t status,
                           size_t timeouts, ares_dns_record_t *dnsrec)
{
  ares_channel_t *channel = request->channel;

  /* Only a region delivers the completion list.  Outside one the callback
   * would wait for some later, unrelated call. */
  assert(channel->deferred_cb_depth > 0);

  /* The table does not own the request, and an ID is never reused, so removing
   * by ID cannot evict a different request.  Removed now rather than when the
   * callback runs: the request has ended, so a lookup of its ID is a miss. */
  ares_htable_u64vp_remove(channel->requests_by_id, request->id);

  /* Nothing reads the transaction after this point.  Freeing it here also
   * unlinks it from every lookup structure, so nothing can end it again. */
  if (request->query != NULL) {
    ares_free_query(request->query);
    request->query = NULL;
  }

  request->status   = status;
  request->timeouts = timeouts;
  request->dnsrec   = dnsrec;
  ares_llist_node_mvparent_last(request->node, channel->completions);
}

void ares_request_dispatch(ares_channel_t *channel)
{
  ares_llist_node_t *node;

  if (ares_llist_len(channel->completions) == 0) {
    return;
  }

  /* Re-read the head each time: a callback may start a request that
   * completes at once, and it is appended to this same list.  It runs in this
   * loop rather than in a nested one, so the stack does not grow. */
  while ((node = ares_llist_node_first(channel->completions)) != NULL) {
    ares_request_t *request = ares_llist_node_claim(node);

    /* ares_destroy(3): a request made from inside a refusal notification is
     * refused without another one. */
    channel->in_shutdown_refusal = request->shutdown_refusal;
    request->callback(request->arg, request->status, request->timeouts,
                      request->dnsrec);
    channel->in_shutdown_refusal = ARES_FALSE;

    ares_dns_record_destroy(request->dnsrec);
    ares_free(request);
  }

  /* Wake ares_queue_wait_empty() only now that the callbacks have run.  One of
   * them may have started a new query, which keeps the queue busy. */
  ares_queue_notify_empty(channel);
}
