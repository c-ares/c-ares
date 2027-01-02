/* MIT License
 *
 * Copyright (c) 2023 Brad House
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

/*! Upper limit on the bytes held by all entries of a query cache, as counted by
 *  ares_qcache_entry_size().  An entry for an ordinary address lookup counts
 *  for roughly 470 bytes, so this is room for about 18,000 names. */
#define ARES_QCACHE_MAX_BYTES ((size_t)8 * 1024 * 1024)

/*! Allowance per entry for the hashtable and list nodes that refer to it, so
 *  that the limit also holds for a large number of small entries. */
#define ARES_QCACHE_ENTRY_OVERHEAD 320

struct ares_qcache {
  ares_htable_strvp_t *cache;
  ares_slist_t        *expire;
  /*! Every entry in expire, least recently used first.  Does not own them. */
  ares_llist_t        *lru;
  unsigned int         max_ttl;
  /*! Sum of ares_qcache_entry_size() over every entry in expire */
  size_t               bytes;
};

typedef struct {
  /*! Cache this entry is counted in, NULL until it has been counted */
  ares_qcache_t     *qcache;
  char              *key;
  /*! Response in wire format.  A parsed record takes many times the memory of
   *  the message it came from (every record holds its own expanded copy of
   *  each name), and is of no use here: each hit is handed a private copy. */
  unsigned char     *msg;
  size_t             msg_len;
  time_t             expire_ts;
  time_t             insert_ts;
  /*! Node owning this entry in ares_qcache_t.expire, so a duplicate insert can
   *  drop the entry it replaces instead of orphaning it. */
  ares_slist_node_t *node;
  /*! Node of this entry in ares_qcache_t.lru */
  ares_llist_node_t *lru_node;
} ares_qcache_entry_t;

char *ares_qcache_calc_key(const ares_dns_record_t *dnsrec)
{
  ares_buf_t      *buf = ares_buf_create();
  size_t           i;
  ares_status_t    status;
  ares_dns_flags_t flags;

  if (dnsrec == NULL || buf == NULL) {
    return NULL; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Format is
   * OPCODE|FLAGS[|EDNS|VER|FLAGS[|ID:HEX]...]|QDCOUNT[|TYPE|CLASS|LEN:QNAME]...
   *
   * The EDNS section matters: an answer fetched under one set of EDNS options
   * is not interchangeable with one fetched under another.  A request with no
   * OPT record appends nothing; note that EDNS is on by default, so ordinary
   * lookups do carry one and their keys did change with this.
   *
   * Everything a caller does not control is emitted before the questions, so
   * the names are always last.  A name reaches the key unescaped, so anything
   * keyed after it could otherwise be imitated by a name containing that same
   * text, giving two different requests one key.  The question count is part
   * of that: without it, a request with two questions and a request with one
   * whose name spells out the second produce identical keys.  Each name is
   * also length-prefixed, so adjacent names cannot be made to run together
   * even when the question counts match. */

  status = ares_buf_append_str(
    buf, ares_dns_opcode_tostr(ares_dns_record_get_opcode(dnsrec)));
  if (status != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_byte(buf, '|');
  if (status != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  flags = ares_dns_record_get_flags(dnsrec);
  /* RD, CD and AD.  AD is here because RFC 6840 section 5.7 defines it in a
   * request as a signal that the requester wants the AD bit evaluated in the
   * response, and section 5.8 says a validating resolver should only set AD
   * in a response when the request carried DO or AD -- so an answer fetched
   * without it can legitimately differ from one fetched with it. */
  if (flags & ARES_FLAG_RD) {
    status = ares_buf_append_str(buf, "rd");
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  if (flags & ARES_FLAG_CD) {
    status = ares_buf_append_str(buf, "cd");
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  if (flags & ARES_FLAG_AD) {
    status = ares_buf_append_str(buf, "ad");
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* EDNS state.  Skipped entirely when the request carries no OPT record. */
  {
    const ares_dns_rr_t *opt = ares_dns_get_opt_rr_const(dnsrec);

    if (opt != NULL) {
      size_t opt_cnt = ares_dns_rr_get_opt_cnt(opt, ARES_RR_OPT_OPTIONS);
      size_t j;

      status = ares_buf_append_str(buf, "|EDNS|");
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      status = ares_buf_append_num_hex(
        buf, ares_dns_rr_get_u8(opt, ARES_RR_OPT_VERSION), 0);
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      status = ares_buf_append_byte(buf, '|');
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      /* Carries the DO bit, so a DNSSEC-aware request cannot be served an
       * answer that was fetched without it. */
      status = ares_buf_append_num_hex(
        buf, ares_dns_rr_get_u16(opt, ARES_RR_OPT_FLAGS), 0);
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }

      /* The advertised UDP payload size is deliberately excluded: it
       * constrains how a response is transported, not what it says.  A server
       * that cannot fit the additional section may omit it without setting
       * the TC bit (RFC 2181 section 9), so two sizes can produce answers
       * that differ outside the answer section; that is accepted here. */
      for (j = 0; j < opt_cnt; j++) {
        const unsigned char *val     = NULL;
        size_t               val_len = 0;
        unsigned short       optid =
          ares_dns_rr_get_opt(opt, ARES_RR_OPT_OPTIONS, j, &val, &val_len);

        /* DNS cookies are per-server transport state and say nothing about
         * the content of an answer.  A cookie c-ares adds never reaches here
         * -- ares_cookie_apply() writes to query->query, after this key has
         * been derived -- so this only ever skips one the caller supplied. */
        if (optid == ARES_OPT_PARAM_COOKIE) {
          continue;
        }

        status = ares_buf_append_byte(buf, '|');
        if (status != ARES_SUCCESS) {
          goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
        }
        status = ares_buf_append_num_hex(buf, optid, 0);
        if (status != ARES_SUCCESS) {
          goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
        }
        status = ares_buf_append_byte(buf, ':');
        if (status != ARES_SUCCESS) {
          goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
        }
        if (val != NULL) {
          status = ares_buf_append_hexbytes(buf, val, val_len);
          if (status != ARES_SUCCESS) {
            goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
          }
        }
      }
    }
  }

  status = ares_buf_append_byte(buf, '|');
  if (status != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_num_dec(buf, ares_dns_record_query_cnt(dnsrec), 0);
  if (status != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < ares_dns_record_query_cnt(dnsrec); i++) {
    const char         *name;
    size_t              name_len;
    ares_dns_rec_type_t qtype;
    ares_dns_class_t    qclass;
    ares_bool_t         is_absolute = ARES_FALSE;

    status = ares_dns_record_query_get(dnsrec, i, &name, &qtype, &qclass);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    status = ares_buf_append_byte(buf, '|');
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Numeric, not the mnemonic: ares_dns_rec_type_tostr() returns "UNKNOWN"
     * for every type outside its table, and ares_dns_record_query_add() does
     * not validate the type, so any 16-bit value reaches here through the
     * ordinary public API.  Two such lookups -- LOC and DNAME, say -- would
     * otherwise key identically and be answered with each other's records.
     * The key only has to be injective, not readable. */
    status = ares_buf_append_num_dec(buf, (size_t)qtype, 0);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_byte(buf, '|');
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Numeric for the same reason.  ares_dns_record_query_add() does reject
     * classes outside its list today, so the mnemonic is safe -- but the key
     * should not depend on that validation staying where it is. */
    status = ares_buf_append_num_dec(buf, (size_t)qclass, 0);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_byte(buf, '|');
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* On queries, an unescaped '.' may be appended to the name to indicate an
     * explicit name lookup without performing a search.  Strip this since it is
     * not part of a cached response.  An escaped trailing "\." is part of the
     * final label and must be preserved. */
    name_len = ares_strlen(name);
    ares_name_dot_cnt(name, &is_absolute);
    if (is_absolute) {
      name_len--;
    }

    /* Length-prefix the name so it is self-delimiting.  The question count
     * above stops one question imitating two, but with the counts equal the
     * boundary between adjacent names is still guessable, since names reach
     * the key unescaped separated only by '|'.  A length makes each name
     * unambiguous for any question count. */
    status = ares_buf_append_num_dec(buf, name_len, 0);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_byte(buf, ':');
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    if (name_len > 0) {
      status = ares_buf_append(buf, (const unsigned char *)name, name_len);
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }

  return ares_buf_finish_str(buf, NULL);

/* LCOV_EXCL_START: OutOfMemory */
fail:
  ares_buf_destroy(buf);
  return NULL;
  /* LCOV_EXCL_STOP */
}

/*! Approximate memory taken up by an entry.  Must return the same value for as
 *  long as the entry exists. */
static size_t ares_qcache_entry_size(const ares_qcache_entry_t *entry)
{
  return sizeof(*entry) + ARES_QCACHE_ENTRY_OVERHEAD + ares_strlen(entry->key) +
         1 + entry->msg_len;
}

/*! Drop one entry.  Destroys the entry itself. */
static void ares_qcache_remove_node(ares_qcache_t     *cache,
                                    ares_slist_node_t *node)
{
  const ares_qcache_entry_t *entry = ares_slist_node_val(node);

  ares_htable_strvp_remove(cache->cache, entry->key);
  ares_slist_node_destroy(node);
}

/*! Make room for an entry of the given size by dropping the least recently used
 *  entries.  The TTL must not decide: whoever runs the server for a name picks
 *  it, so names with a long TTL could keep all others out of the cache. */
static void ares_qcache_make_room(ares_qcache_t *cache, size_t size)
{
  const ares_qcache_entry_t *entry;

  while (cache->bytes > ARES_QCACHE_MAX_BYTES - size &&
         (entry = ares_llist_first_val(cache->lru)) != NULL) {
    ares_qcache_remove_node(cache, entry->node);
  }
}

static void ares_qcache_expire(ares_qcache_t *cache, const ares_timeval_t *now)
{
  ares_slist_node_t *node;

  if (cache == NULL) {
    return;
  }

  while ((node = ares_slist_node_first(cache->expire)) != NULL) {
    const ares_qcache_entry_t *entry = ares_slist_node_val(node);

    /* If now is NULL, we're flushing everything, so don't break */
    if (now != NULL && entry->expire_ts > now->sec) {
      break;
    }

    ares_qcache_remove_node(cache, node);
  }
}

void ares_qcache_flush(ares_qcache_t *cache)
{
  ares_qcache_expire(cache, NULL /* flush all */);
}

void ares_qcache_destroy(ares_qcache_t *cache)
{
  if (cache == NULL) {
    return;
  }

  ares_htable_strvp_destroy(cache->cache);
  ares_slist_destroy(cache->expire);
  ares_llist_destroy(cache->lru);
  ares_free(cache);
}

static int ares_qcache_entry_sort_cb(const void *arg1, const void *arg2)
{
  const ares_qcache_entry_t *entry1 = arg1;
  const ares_qcache_entry_t *entry2 = arg2;

  if (entry1->expire_ts > entry2->expire_ts) {
    return 1;
  }

  if (entry1->expire_ts < entry2->expire_ts) {
    return -1;
  }

  return 0;
}

static void ares_qcache_entry_destroy_cb(void *arg)
{
  ares_qcache_entry_t *entry = arg;
  if (entry == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (entry->qcache != NULL) {
    entry->qcache->bytes -= ares_qcache_entry_size(entry);
  }

  ares_llist_node_destroy(entry->lru_node);
  ares_free(entry->key);
  ares_free(entry->msg);
  ares_free(entry);
}

ares_status_t ares_qcache_create(ares_rand_state     *rand_state,
                                 const unsigned char *htable_key,
                                 unsigned int         max_ttl,
                                 ares_qcache_t      **cache_out)
{
  ares_status_t  status = ARES_SUCCESS;
  ares_qcache_t *cache;

  cache = ares_malloc_zero(sizeof(*cache));
  if (cache == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  cache->cache = ares_htable_strvp_create_keyed(NULL, htable_key);
  if (cache->cache == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  cache->expire = ares_slist_create(rand_state, ares_qcache_entry_sort_cb,
                                    ares_qcache_entry_destroy_cb);
  if (cache->expire == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  cache->lru = ares_llist_create(NULL);
  if (cache->lru == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  cache->max_ttl = max_ttl;

done:
  if (status != ARES_SUCCESS) {
    *cache_out = NULL;
    ares_qcache_destroy(cache);
    return status;
  }

  *cache_out = cache;
  return status;
}

static unsigned int ares_qcache_calc_minttl(const ares_dns_record_t *dnsrec)
{
  unsigned int minttl = 0xFFFFFFFF;
  size_t       sect;

  for (sect = ARES_SECTION_ANSWER; sect <= ARES_SECTION_ADDITIONAL; sect++) {
    size_t i;
    for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, (ares_dns_section_t)sect);
         i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(dnsrec, (ares_dns_section_t)sect, i);
      ares_dns_rec_type_t type = ares_dns_rr_get_type(rr);
      unsigned int        ttl  = ares_dns_rr_get_ttl(rr);

      /* OPT and SIG have no cache TTL. Authority SOAs are handled separately
       * for negative caching (RFC 2308 Section 5). */
      if (type == ARES_REC_TYPE_OPT || type == ARES_REC_TYPE_SIG ||
          (type == ARES_REC_TYPE_SOA && sect == ARES_SECTION_AUTHORITY)) {
        continue;
      }

      if (ttl < minttl) {
        minttl = ttl;
      }
    }
  }

  return minttl;
}

static unsigned int ares_qcache_soa_minimum(const ares_dns_record_t *dnsrec)
{
  size_t i;

  /* RFC 2308 Section 5 says its the minimum of MINIMUM and the TTL of the
   * record. */
  for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_AUTHORITY, i);
    ares_dns_rec_type_t type = ares_dns_rr_get_type(rr);
    unsigned int        ttl;
    unsigned int        minimum;

    if (type != ARES_REC_TYPE_SOA) {
      continue;
    }

    minimum = ares_dns_rr_get_u32(rr, ARES_RR_SOA_MINIMUM);
    ttl     = ares_dns_rr_get_ttl(rr);

    if (ttl > minimum) {
      return minimum;
    }
    return ttl;
  }

  return 0;
}

/* RFC 2308 Section 2.2: NODATA has no relevant answers, but may contain a
 * CNAME chain in the answer section. */
static ares_bool_t ares_qcache_is_nodata(const ares_dns_record_t *dnsrec)
{
  ares_dns_rec_type_t qtype;
  size_t              i;

  if (ares_dns_record_query_get(dnsrec, 0, NULL, &qtype, NULL) !=
      ARES_SUCCESS) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, i);
    ares_dns_rec_type_t type = ares_dns_rr_get_type(rr);

    if (type == ARES_REC_TYPE_RAW_RR) {
      type = (ares_dns_rec_type_t)ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE);
    }

    if (qtype == ARES_REC_TYPE_ANY || type == qtype) {
      return ARES_FALSE;
    }
  }

  return ARES_TRUE;
}

static ares_status_t ares_qcache_insert_int(ares_qcache_t           *qcache,
                                            const ares_dns_record_t *qresp,
                                            const char              *key,
                                            const ares_timeval_t    *now)
{
  ares_qcache_entry_t *entry;
  ares_status_t        status;
  size_t               size;
  unsigned int         ttl;
  ares_dns_rcode_t     rcode = ares_dns_record_get_rcode(qresp);
  ares_dns_flags_t     flags = ares_dns_record_get_flags(qresp);

  if (qcache == NULL || qresp == NULL) {
    return ARES_EFORMERR;
  }

  /* Only save NOERROR or NXDOMAIN */
  if (rcode != ARES_RCODE_NOERROR && rcode != ARES_RCODE_NXDOMAIN) {
    return ARES_ENOTIMP;
  }

  /* Don't save truncated queries */
  if (flags & ARES_FLAG_TC) {
    return ARES_ENOTIMP;
  }

  /* Determine the TTL to cache under.  For a negative answer -- NXDOMAIN, or a
   * NOERROR/NODATA response that carries no records answering the question --
   * RFC 2308 Section 5 says the negative-cache TTL is derived from the SOA
   * record in the authority section, not from a default.
   * ares_qcache_soa_minimum() returns 0 when no SOA is present, which (via the
   * ttl == 0 check below) leaves the negative answer uncached so the next
   * lookup re-queries the wire. */
  if (rcode == ARES_RCODE_NXDOMAIN || ares_qcache_is_nodata(qresp)) {
    unsigned int minttl = ares_qcache_calc_minttl(qresp);

    ttl = ares_qcache_soa_minimum(qresp);
    /* Also bound it by the TTL of every other record in the response, so a
     * CNAME chain leading to the negative answer does not outlive its own
     * TTL. */
    if (minttl < ttl) {
      ttl = minttl;
    }
  } else {
    ttl = ares_qcache_calc_minttl(qresp);
  }

  if (ttl > qcache->max_ttl) {
    ttl = qcache->max_ttl;
  }

  /* Don't cache something that is already expired */
  if (ttl == 0) {
    return ARES_EREFUSED;
  }

  entry = ares_malloc_zero(sizeof(*entry));
  if (entry == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_write(qresp, &entry->msg, &entry->msg_len);
  if (status != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  entry->expire_ts = (time_t)now->sec + (time_t)ttl;
  entry->insert_ts = (time_t)now->sec;

  /* The key was derived from the caller's request when the query was created.
   * It must not be recomputed from query->query here: the EDNS fallback path
   * strips the OPT record from that record before a successful retry, so a
   * key derived from it would not match the one a later lookup computes. */
  entry->key = ares_strdup(key);
  if (entry->key == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Concurrent identical queries are not merged, so the same key can be
   * inserted more than once.  The hashtable has no value destructor -- the
   * expire list owns the entries -- so drop the entry being replaced, or it
   * would linger unreachable until its TTL ran out and then evict this one
   * from the hashtable by key. */
  {
    ares_qcache_entry_t *old_entry =
      ares_htable_strvp_get_direct(qcache->cache, entry->key);

    if (old_entry != NULL) {
      ares_qcache_remove_node(qcache, old_entry->node);
    }
  }

  size = ares_qcache_entry_size(entry);
  if (size > ARES_QCACHE_MAX_BYTES) {
    status = ARES_ENOTIMP; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto fail;             /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  ares_qcache_make_room(qcache, size);

  if (!ares_htable_strvp_insert(qcache->cache, entry->key, entry)) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  entry->lru_node = ares_llist_insert_last(qcache->lru, entry);
  if (entry->lru_node == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  entry->node = ares_slist_insert(qcache->expire, entry);
  if (entry->node == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  entry->qcache  = qcache;
  qcache->bytes += size;

  return ARES_SUCCESS;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  if (entry->key != NULL) {
    ares_htable_strvp_remove(qcache->cache, entry->key);
  }
  ares_qcache_entry_destroy_cb(entry);
  return status;
  /* LCOV_EXCL_STOP */
}

ares_status_t ares_qcache_fetch(ares_channel_t       *channel,
                                const ares_timeval_t *now, const char *key,
                                ares_dns_record_t **dnsrec_resp)
{
  ares_qcache_entry_t *entry;
  ares_status_t        status = ARES_SUCCESS;

  if (channel == NULL || key == NULL || dnsrec_resp == NULL) {
    return ARES_EFORMERR;
  }

  *dnsrec_resp = NULL;

  if (channel->qcache == NULL) {
    return ARES_ENOTFOUND;
  }

  ares_qcache_expire(channel->qcache, now);

  entry = ares_htable_strvp_get_direct(channel->qcache->cache, key);
  if (entry == NULL) {
    status = ARES_ENOTFOUND;
    goto done;
  }

  ares_llist_node_mvparent_last(entry->lru_node, channel->qcache->lru);

  /* Hand back a record the caller owns, parsed from the stored message.
   * This is passed straight into an application callback, and that callback
   * is allowed to re-enter c-ares.  Any lookup it starts runs the expiry
   * reaper first, and changing the server list flushes the cache outright --
   * either would destroy this entry while the callback still held a pointer
   * into it. */
  status = ares_dns_parse(entry->msg, entry->msg_len, 0, dnsrec_resp);
  if (status != ARES_SUCCESS) {
    /* Report a miss so the lookup falls through to a real query rather than
     * failing outright: nothing that can go wrong here is a reason to fail a
     * lookup that would have gone to a server a moment earlier. */
    status = ARES_ENOTFOUND; /* LCOV_EXCL_LINE: UntestablePath */
    goto done;               /* LCOV_EXCL_LINE: UntestablePath */
  }

  ares_dns_record_ttl_decrement(*dnsrec_resp,
                                (unsigned int)(now->sec - entry->insert_ts));

done:
  return status;
}

ares_status_t ares_qcache_insert(ares_channel_t          *channel,
                                 const ares_timeval_t    *now,
                                 const ares_query_t      *query,
                                 const ares_dns_record_t *dnsrec)
{
  /* No key means caching is switched off.
   * ares_init_options() always creates the cache object -- it is disabled by
   * a zero maximum TTL, not by a NULL pointer -- so this is the only place
   * the distinction is visible here. */
  if (query->qcache_key == NULL) {
    return ARES_ENOTIMP;
  }

  return ares_qcache_insert_int(channel->qcache, dnsrec, query->qcache_key,
                                now);
}
