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

ares_status_t ares_send_nolock(ares_channel_t *channel, ares_server_t *server,
                               ares_send_flags_t        flags,
                               const ares_dns_record_t *dnsrec,
                               ares_callback_dnsrec callback, void *arg,
                               unsigned short *qid)
{
  ares_query_t      *query;
  ares_timeval_t     now;
  ares_status_t      status;
  unsigned short     id;
  ares_dns_record_t *dnsrec_resp = NULL;
  char              *qcache_key  = NULL;
  ares_array_t      *requeue     = NULL;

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
   * ares_destroy(3) documents.  Public lookup functions that allocate state for
   * a request check ares_channel_refuses_silently() first, as nothing would
   * release it after a silent refusal. */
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

  if (qcache_key != NULL && !(flags & ARES_SEND_FLAG_NOCACHE)) {
    /* Check query cache */
    status = ares_qcache_fetch(channel, &now, qcache_key, &dnsrec_resp);
    if (status != ARES_ENOTFOUND) {
      /* ARES_SUCCESS means we retrieved the cache, anything else is a critical
       * failure, all result in termination */
      ares_free(qcache_key);
      /* The cached record carries the ID of the original response; report
       * this request's unique ID instead, as the network path does.
       *
       * A cache hit is still answered when every ID is held by an outstanding
       * query; with that many in flight, many can be served from the cache.
       * It then gets a random ID that some outstanding query also holds.
       * That is harmless: a cache hit never enters queries_by_qid, so no
       * answer or cancellation can be matched to it, and the record and *qid
       * carry the same ID, which is all ares_getaddrinfo()'s
       * terminate_retries() relies on to find its sibling query. */
      if (dnsrec_resp != NULL) {
        id = qids_exhausted(channel) ? ares_generate_new_id(channel->rand_state)
                                     : generate_unique_qid(channel);
        ares_dns_record_set_id(dnsrec_resp, id);
        if (qid) {
          *qid = id;
        }
      }
      callback(arg, status, 0, dnsrec_resp);
      ares_dns_record_destroy(dnsrec_resp);
      return status;
    }
  }

  /* RFC 1035 section 4.1.1 gives the query ID 16 bits.  Once every ID is held
   * by an outstanding query, generate_unique_qid() would never return. */
  if (qids_exhausted(channel)) {
    ares_free(qcache_key);
    callback(arg, ARES_ENOMEM, 0, NULL);
    return ARES_ENOMEM;
  }
  id = generate_unique_qid(channel);

  /* Allocate space for query and allocated fields. */
  query = ares_malloc(sizeof(ares_query_t));
  if (!query) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_free(qcache_key);
    callback(arg, ARES_ENOMEM, 0, NULL);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }
  memset(query, 0, sizeof(*query));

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

  status = ares_dns_record_duplicate_ex(&query->query, dnsrec);
  if (status != ARES_SUCCESS) {
    /* Sometimes we might get a EBADRESP response from duplicate due to
     * the way it works (write and parse), rewrite it to EBADQUERY. */
    if (status == ARES_EBADRESP) {
      status = ARES_EBADQUERY;
    }
    /* ares_free_query() rather than ares_free(): the query was zeroed above,
     * so detaching finds every node NULL and the qid not yet registered, and
     * it also releases qcache_key.  Reachable without memory pressure -- a
     * name that is not a valid hostname fails the duplicate. */
    ares_free_query(query);
    callback(arg, status, 0, NULL);
    return status;
  }

  ares_dns_record_set_id(query->query, id);

  if (channel->flags & ARES_FLAG_DNS0x20 && !query->using_tcp) {
    status = ares_apply_dns0x20(channel, query);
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

  /* Reserve room for the one deferred entry this send may produce (a
   * requeue or the terminal endquery) before the query goes any
   * further: once it is registered by qid and sent, only that entry can
   * still complete it if the send fails, so the room has to exist
   * first, then chain the query into the list of all queries.  The
   * reservation takes the channel's spare list, so in steady state it
   * allocates nothing.  Either failure refuses admission through the same
   * out-of-memory exit: the callback runs with ARES_ENOMEM and the
   * query is freed, never having been sent. */
  status = ares_requeue_reserve(channel, &requeue);
  if (status == ARES_SUCCESS) {
    query->node_all_queries =
      ares_llist_insert_last(channel->all_queries, query);
  }
  if (status != ARES_SUCCESS || query->node_all_queries == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_requeue_release(channel, &requeue);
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
     * application callback a second time for one lookup, and free it.  End it
     * like any other query: unlink first, notify second. */
    ares_requeue_release(channel, &requeue);
    ares_finish_query(query, ARES_ENOMEM, 0, NULL);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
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
  status = ares_send_query(server, query, &now, &requeue);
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
  ares_status_t      status;
  void              *carg = NULL;

  if (channel == NULL) {
    return;
  }

  /* Hold the lock and a deferred-callback region across the whole call, as
   * the other entry points do, including the argument and allocation
   * failures that invoke the callback before any lookup starts: that is what
   * lets ares_destroy() recognize a call from within the callback and ignore
   * it.  See ares_channel_lock_notify(). */
  ares_channel_lock_notify(channel);

  /* Verify that the query is at least long enough to hold the header. */
  if (qlen < HFIXEDSZ || qlen >= (1 << 16)) {
    callback(arg, ARES_EBADQUERY, 0, NULL, 0);
    goto done;
  }

  if (ares_channel_refuses_silently(channel)) {
    goto done;
  }

  status = ares_dns_parse(qbuf, (size_t)qlen, 0, &dnsrec);
  if (status != ARES_SUCCESS) {
    callback(arg, (int)status, 0, NULL, 0);
    goto done;
  }

  carg = ares_dnsrec_convert_arg(callback, arg);
  if (carg == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    status = ARES_ENOMEM;
    callback(arg, (int)status, 0, NULL, 0);
    goto done;
    /* LCOV_EXCL_STOP */
  }

  ares_send_dnsrec(channel, dnsrec, ares_dnsrec_convert_cb, carg, NULL);

done:
  ares_channel_unlock_notify(channel);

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
