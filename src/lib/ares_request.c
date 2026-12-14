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

  if (!ares_htable_u64vp_insert(channel->requests_by_id, request->id,
                                request)) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_free(request);
    return NULL;
    /* LCOV_EXCL_STOP */
  }

  /* Only advance once the ID is registered.  The counter never goes back, so
   * an ID is never handed out twice. */
  channel->next_request_id++;
  return request;
}

ares_request_t *ares_request_find(const ares_channel_t *channel,
                                  ares_uint64_t         id)
{
  return ares_htable_u64vp_get_direct(channel->requests_by_id, id);
}

void ares_request_unlink(ares_request_t *request)
{
  /* The table does not own the request, and an ID is never reused, so removing
   * by ID cannot evict a different request. */
  ares_htable_u64vp_remove(request->channel->requests_by_id, request->id);
}

void ares_request_free(ares_request_t *request)
{
  ares_request_unlink(request);
  ares_free_query(request->query);
  /* Zero out some important stuff, to help catch bugs */
  request->query    = NULL;
  request->callback = NULL;
  request->arg      = NULL;
  ares_free(request);
}
