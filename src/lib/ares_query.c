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

typedef struct {
  ares_callback_dnsrec callback;
  void                *arg;
} ares_query_dnsrec_arg_t;

ares_status_t ares_query_reply_status(ares_status_t            status,
                                      const ares_dns_record_t *dnsrec)
{
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* Pull the response code and answer count from the packet and convert any
   * errors. */
  return ares_dns_query_reply_tostatus(
    ares_dns_record_get_rcode(dnsrec),
    ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));
}

static void ares_query_dnsrec_cb(void *arg, ares_status_t status,
                                 size_t                   timeouts,
                                 const ares_dns_record_t *dnsrec)
{
  ares_query_dnsrec_arg_t *qquery = arg;

  qquery->callback(qquery->arg, ares_query_reply_status(status, dnsrec),
                   timeouts, dnsrec);
  ares_free(qquery);
}

/* Build the query ares_query() sends for a name */
static ares_status_t ares_query_create(const ares_channel_t *channel,
                                       const char           *name,
                                       ares_dns_class_t      dnsclass,
                                       ares_dns_rec_type_t   type,
                                       ares_dns_record_t   **dnsrec)
{
  ares_dns_flags_t flags = 0;

  if (!(channel->flags & ARES_FLAG_NORECURSE)) {
    flags |= ARES_FLAG_RD;
  }

  return ares_dns_record_create_query(
    dnsrec, name, dnsclass, type, 0, flags,
    (size_t)(channel->flags & ARES_FLAG_EDNS) ? channel->ednspsz : 0);
}

void ares_request_query(ares_request_t *request, const char *name,
                        ares_dns_class_t dnsclass, ares_dns_rec_type_t type,
                        ares_request_step_t step, void *step_arg)
{
  ares_status_t      status;
  ares_dns_record_t *dnsrec = NULL;

  /* See ares_request_send() */
  if (request->ended) {
    return;
  }

  status = ares_query_create(request->channel, name, dnsclass, type, &dnsrec);
  if (status != ARES_SUCCESS) {
    /* A ".onion" name (RFC 7686), such as one a search domain produced, or
     * out of memory.  An outcome of this transaction, not of the lookup: the
     * continuation goes on to the next name or source. */
    ares_request_fail_query(request, status, step, step_arg);
    return;
  }

  ares_request_send(request, NULL, 0, dnsrec, step, step_arg, NULL);
  ares_dns_record_destroy(dnsrec);
}

ares_status_t ares_query_nolock(ares_channel_t *channel, const char *name,
                                ares_dns_class_t     dnsclass,
                                ares_dns_rec_type_t  type,
                                ares_callback_dnsrec callback, void *arg,
                                unsigned short *qid)
{
  ares_status_t            status;
  ares_dns_record_t       *dnsrec = NULL;
  ares_query_dnsrec_arg_t *qquery = NULL;

  if (channel == NULL || callback == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Nothing would free the state allocated below */
  if (ares_channel_refuses_silently(channel)) {
    return ARES_EDESTRUCTION;
  }

  /* Input errors and allocation failures below are delivered through the
   * completion list, as every other outcome is. */
  if (name == NULL) {
    return ares_request_fail(channel, callback, arg, ARES_EFORMERR);
  }

  status = ares_query_create(channel, name, dnsclass, type, &dnsrec);
  if (status != ARES_SUCCESS) {
    /* A ".onion" name (RFC 7686), or out of memory */
    return ares_request_fail(channel, callback, arg, status);
  }

  qquery = ares_malloc(sizeof(*qquery));
  if (qquery == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_dns_record_destroy(dnsrec);
    return ares_request_fail(channel, callback, arg, ARES_ENOMEM);
    /* LCOV_EXCL_STOP */
  }

  qquery->callback = callback;
  qquery->arg      = arg;

  /* Send it off.  qcallback will be called when we get an answer. */
  status = ares_send_nolock(channel, NULL, 0, dnsrec, ares_query_dnsrec_cb,
                            qquery, qid);

  ares_dns_record_destroy(dnsrec);
  return status;
}

ares_status_t ares_query_dnsrec(ares_channel_t *channel, const char *name,
                                ares_dns_class_t     dnsclass,
                                ares_dns_rec_type_t  type,
                                ares_callback_dnsrec callback, void *arg,
                                unsigned short *qid)
{
  ares_status_t status;

  if (qid != NULL) {
    *qid = 0;
  }

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  ares_channel_lock_notify(channel);
  status = ares_query_nolock(channel, name, dnsclass, type, callback, arg, qid);
  ares_channel_unlock_notify(channel);
  return status;
}

void ares_query(ares_channel_t *channel, const char *name, int dnsclass,
                int type, ares_callback callback, void *arg)
{
  void *carg = NULL;

  if (channel == NULL) {
    return;
  }

  /* Hold the lock and a deferred-callback region across the whole call, as
   * the other entry points do, including the argument and allocation
   * failures that invoke the callback before any lookup starts: that is what
   * lets ares_destroy() recognize a call from within the callback and ignore
   * it.  See ares_channel_lock_notify(). */
  ares_channel_lock_notify(channel);

  if (ares_channel_refuses_silently(channel)) {
    goto done;
  }

  /* Part of allocating the request: on failure it is reported inline, before
   * any channel state changes, as ares_query(3) documents. */
  carg = ares_dnsrec_convert_arg(callback, arg);
  if (carg == NULL) {
    callback(arg, ARES_ENOMEM, 0, NULL, 0); /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;                              /* LCOV_EXCL_LINE: OutOfMemory */
  }

  ares_query_nolock(channel, name, (ares_dns_class_t)dnsclass,
                    (ares_dns_rec_type_t)type, ares_dnsrec_convert_cb, carg,
                    NULL);

done:
  ares_channel_unlock_notify(channel);
}
