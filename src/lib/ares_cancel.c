/* MIT License
 *
 * Copyright (c) 2004 Daniel Stenberg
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

/*
 * ares_cancel() cancels all ongoing requests/resolves that might be going on
 * on the given channel. It does NOT kill the channel, use ares_destroy() for
 * that.
 */
void ares_cancel(ares_channel_t *channel)
{
  if (channel == NULL) {
    return;
  }

  ares_channel_lock_notify(channel);

  /* Before the callbacks, which may add new queries */
  ares_ddr_cancel_pending(channel);

  if (ares_llist_len(channel->all_queries) > 0) {
    ares_llist_node_t *node = NULL;

    /* Move the current queries to the cancellation list, so that only those
     * queries which were present on entry into this function are cancelled.
     * New queries added by callbacks of queries being cancelled will not be
     * cancelled themselves unless a callback calls ares_cancel() again.
     */
    while ((node = ares_llist_node_first(channel->all_queries)) != NULL) {
      ares_llist_node_mvparent_last(node, channel->queries_being_cancelled);
    }

    /* Re-read the head each iteration rather than caching the next node: a
     * callback below may cause other queries in this same list to be ended
     * and their nodes destroyed. */
    while ((node = ares_llist_node_first(channel->queries_being_cancelled)) !=
           NULL) {
      /* NOTE: its possible this may enqueue new queries */
      ares_finish_query(ares_llist_node_val(node), ARES_ECANCELLED, 0, NULL);
    }
  }

  /* See if the connections should be cleaned up */
  ares_check_cleanup_conns(channel);

  ares_queue_notify_empty(channel);
  ares_channel_unlock_notify(channel);
}
