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
#include "ares_llist.h"
#include "ares_htable.h"

/* ares_htable is the hash table primitive behind the typed ares_htable_*
 * wrappers.  Its implementation indexes its bucket array with hashes masked to
 * the table size and hashes raw keys of a length passed with them. */
ARES_UNSAFE_BUFFERS_BEGIN

#define ARES__HTABLE_MAX_BUCKETS    (1U << 24)
#define ARES__HTABLE_MIN_BUCKETS    (1U << 4)
#define ARES__HTABLE_EXPAND_PERCENT 75

struct ares_htable {
  ares_htable_hashfunc_t    hash; /* NULL if secret is used instead */
  ares_htable_bucket_key_t  bucket_key;
  ares_htable_bucket_free_t bucket_free;
  ares_htable_key_eq_t      key_eq;
  unsigned int              seed;
  /*! SipHash key, unused if there is a hash callback */
  unsigned char             secret[ARES_HTABLE_SIPHASH_KEY_LEN];
  unsigned int              size;
  size_t                    num_keys;
  size_t                    num_collisions;
  /* NOTE: if we converted buckets into ares_slist_t we could guarantee on
   *       hash collisions we would have O(log n) worst case insert and search
   *       performance.  (We'd also need to make key_eq into a key_cmp to
   *       support sort).  That said, tables whose string keys may be chosen by
   *       someone else are hashed with SipHash and a secret key.  That makes it
   *       infeasible to pick strings that collide, but only if the key comes
   *       from a real random source.  If ares_rand had to fall back to RC4, the
   *       key may be guessable.  All other tables only have a weak seed, but
   *       their keys aren't chosen by someone else.  ares_slist_t is heavier
   *       weight, so I think using ares_llist_t is an overall win. */
  ares_llist_t            **buckets;
};

static unsigned int ares_htable_generate_seed(ares_htable_t *htable)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
  /* Seed needs to be static for fuzzing */
  return 0;
#else
  unsigned int seed = 0;
  time_t       t    = time(NULL);

  /* Mix stack address, heap address, and time to generate a random seed, it
   * doesn't have to be super secure, just quick.  Tables whose keys may be
   * chosen by someone else need ares_htable_create_str() instead. */
  seed ^= (unsigned int)((size_t)htable & 0xFFFFFFFF);
  seed ^= (unsigned int)((size_t)&seed & 0xFFFFFFFF);
  seed ^= (unsigned int)(((ares_uint64_t)t) & 0xFFFFFFFF);
  return seed;
#endif
}

#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
/* XOR the low len bytes of val into secret, which has room for them */
static void ares_htable_secret_mix(unsigned char *secret, ares_uint64_t val,
                                   size_t len)
{
  size_t i;

  for (i = 0; i < len; i++) {
    secret[i] ^= (unsigned char)((val >> (8 * i)) & 0xFF);
  }
}
#endif

/* Derive the secret of a table from the key of its channel, by XORing in the
 * same values that ares_htable_generate_seed() uses.  Each goes to bytes of its
 * own, so that they can't cancel each other out: the table address to the first
 * 8 (the upper 4 are zero on 32-bit systems), then 4 of the stack address and 4
 * of the time.  They aren't secret, they only make the tables differ. */
static void ares_htable_generate_secret(ares_htable_t       *htable,
                                        const unsigned char *key)
{
  memcpy(htable->secret, key, sizeof(htable->secret));

#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
  /* Secret needs to be static for fuzzing */
  ares_htable_secret_mix(htable->secret, (ares_uint64_t)((size_t)htable), 8);
  ares_htable_secret_mix(htable->secret + 8, (ares_uint64_t)((size_t)&key), 4);
  ares_htable_secret_mix(htable->secret + 12, (ares_uint64_t)time(NULL), 4);
#endif
}

static void ares_htable_buckets_destroy(ares_llist_t **buckets,
                                        unsigned int   size,
                                        ares_bool_t    destroy_vals)
{
  unsigned int i;

  if (buckets == NULL) {
    return;
  }

  for (i = 0; i < size; i++) {
    if (buckets[i] == NULL) {
      continue;
    }

    if (!destroy_vals) {
      ares_llist_replace_destructor(buckets[i], NULL);
    }

    ares_llist_destroy(buckets[i]);
  }

  ares_free(buckets);
}

void ares_htable_destroy(ares_htable_t *htable)
{
  if (htable == NULL) {
    return;
  }
  ares_htable_buckets_destroy(htable->buckets, htable->size, ARES_TRUE);
  ares_free(htable);
}

/* Everything the two create functions have in common.  The caller sets
 * the hash callback and seed, or the secret. */
static ares_htable_t *ares_htable_alloc(ares_htable_bucket_key_t  bucket_key,
                                        ares_htable_bucket_free_t bucket_free,
                                        ares_htable_key_eq_t      key_eq)
{
  ares_htable_t *htable = NULL;

  if (bucket_key == NULL || bucket_free == NULL || key_eq == NULL) {
    goto fail;
  }

  htable = ares_malloc_zero(sizeof(*htable));
  if (htable == NULL) {
    goto fail;
  }

  htable->bucket_key  = bucket_key;
  htable->bucket_free = bucket_free;
  htable->key_eq      = key_eq;
  htable->size        = ARES__HTABLE_MIN_BUCKETS;
  htable->buckets =
    ares_malloc_zero_array(htable->size, sizeof(*htable->buckets));

  if (htable->buckets == NULL) {
    goto fail;
  }

  return htable;

fail:
  ares_htable_destroy(htable);
  return NULL;
}

ares_htable_t *ares_htable_create(ares_htable_hashfunc_t    hash_func,
                                  ares_htable_bucket_key_t  bucket_key,
                                  ares_htable_bucket_free_t bucket_free,
                                  ares_htable_key_eq_t      key_eq)
{
  ares_htable_t *htable;

  if (hash_func == NULL) {
    return NULL;
  }

  htable = ares_htable_alloc(bucket_key, bucket_free, key_eq);
  if (htable == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  htable->hash = hash_func;
  htable->seed = ares_htable_generate_seed(htable);
  return htable;
}

ares_htable_t *ares_htable_create_str(ares_htable_bucket_key_t  bucket_key,
                                      ares_htable_bucket_free_t bucket_free,
                                      ares_htable_key_eq_t      key_eq,
                                      const unsigned char      *key)
{
  ares_htable_t *htable;

  if (key == NULL) {
    return NULL;
  }

  htable = ares_htable_alloc(bucket_key, bucket_free, key_eq);
  if (htable == NULL) {
    return NULL;
  }

  ares_htable_generate_secret(htable, key);
  return htable;
}

const void **ares_htable_all_buckets(const ares_htable_t *htable, size_t *num)
{
  const void **out = NULL;
  size_t       cnt = 0;
  size_t       i;

  if (htable == NULL || num == NULL) {
    return NULL; /* LCOV_EXCL_LINE */
  }

  *num = 0;

  if (htable->num_keys == 0) {
    return NULL;
  }

  out = ares_malloc_zero_array(htable->num_keys, sizeof(*out));
  if (out == NULL) {
    return NULL; /* LCOV_EXCL_LINE */
  }

  for (i = 0; i < htable->size; i++) {
    ares_llist_node_t *node;
    for (node = ares_llist_node_first(htable->buckets[i]); node != NULL;
         node = ares_llist_node_next(node)) {
      out[cnt++] = ares_llist_node_val(node);
    }
  }

  *num = cnt;
  return out;
}

/*! Grabs the Hashtable index from the key and length.  The h index is
 *  the hash of the function reduced to the size of the bucket list.
 *  We are doing "hash & (size - 1)" since we are guaranteeing a power of
 *  2 for size. This is equivalent to "hash % size", but should be more
 * efficient */
static unsigned int ares_htable_idx(const ares_htable_t *htable,
                                    const void          *key)
{
  unsigned int hv;

  if (htable->hash != NULL) {
    hv = htable->hash(key, htable->seed);
  } else {
    hv = (unsigned int)(ares_htable_hash_siphash_casecmp(key, ares_strlen(key),
                                                         htable->secret) &
                        0xFFFFFFFF);
  }

  return hv & (htable->size - 1);
}

static ares_llist_node_t *ares_htable_find(const ares_htable_t *htable,
                                           unsigned int idx, const void *key)
{
  ares_llist_node_t *node = NULL;

  for (node = ares_llist_node_first(htable->buckets[idx]); node != NULL;
       node = ares_llist_node_next(node)) {
    if (htable->key_eq(key, htable->bucket_key(ares_llist_node_val(node)))) {
      break;
    }
  }

  return node;
}

static ares_bool_t ares_htable_expand(ares_htable_t *htable)
{
  ares_llist_t **buckets  = NULL;
  unsigned int   old_size = htable->size;
  size_t         i;
  ares_llist_t **prealloc_llist     = NULL;
  size_t         prealloc_llist_len = 0;
  ares_bool_t    rv                 = ARES_FALSE;

  /* Not a failure, just won't expand */
  if (old_size == ARES__HTABLE_MAX_BUCKETS) {
    return ARES_TRUE; /* LCOV_EXCL_LINE */
  }

  htable->size <<= 1;

  /* We must pre-allocate all memory we'll need before moving entries to the
   * new hash array.  Otherwise if there's a memory allocation failure in the
   * middle, we wouldn't be able to recover. */
  buckets = ares_malloc_zero_array(htable->size, sizeof(*buckets));
  if (buckets == NULL) {
    goto done; /* LCOV_EXCL_LINE */
  }

  /* The maximum number of new llists we'll need is the number of collisions
   * that were recorded */
  prealloc_llist_len = htable->num_collisions;
  if (prealloc_llist_len) {
    prealloc_llist =
      ares_malloc_zero_array(prealloc_llist_len, sizeof(*prealloc_llist));
    if (prealloc_llist == NULL) {
      goto done; /* LCOV_EXCL_LINE */
    }
  }
  for (i = 0; i < prealloc_llist_len; i++) {
    prealloc_llist[i] = ares_llist_create(htable->bucket_free);
    if (prealloc_llist[i] == NULL) {
      goto done;
    }
  }

  /* Iterate across all buckets and move the entries to the new buckets */
  htable->num_collisions = 0;
  for (i = 0; i < old_size; i++) {
    ares_llist_node_t *node;

    /* Nothing in this bucket */
    if (htable->buckets[i] == NULL) {
      continue;
    }

    /* Fast path optimization (most likely case), there is likely only a single
     * entry in both the source and destination, check for this to confirm and
     * if so, just move the bucket over */
    if (ares_llist_len(htable->buckets[i]) == 1) {
      const void *val = ares_llist_first_val(htable->buckets[i]);
      size_t      idx = ares_htable_idx(htable, htable->bucket_key(val));

      if (buckets[idx] == NULL) {
        /* Swap! */
        buckets[idx]       = htable->buckets[i];
        htable->buckets[i] = NULL;
        continue;
      }
    }

    /* Slow path, collisions */
    while ((node = ares_llist_node_first(htable->buckets[i])) != NULL) {
      const void *val = ares_llist_node_val(node);
      size_t      idx = ares_htable_idx(htable, htable->bucket_key(val));

      /* Try fast path again as maybe we popped one collision off and the
       * next we can reuse the llist parent */
      if (buckets[idx] == NULL && ares_llist_len(htable->buckets[i]) == 1) {
        /* Swap! */
        buckets[idx]       = htable->buckets[i];
        htable->buckets[i] = NULL;
        break;
      }

      /* Grab one off our preallocated list */
      if (buckets[idx] == NULL) {
        /* Silence static analysis, this isn't possible but it doesn't know */
        if (prealloc_llist == NULL || prealloc_llist_len == 0) {
          goto done; /* LCOV_EXCL_LINE */
        }
        buckets[idx] = prealloc_llist[prealloc_llist_len - 1];
        prealloc_llist_len--;
      } else {
        /* Collision occurred since the bucket wasn't empty */
        htable->num_collisions++;
      }

      ares_llist_node_mvparent_first(node, buckets[idx]);
    }

    /* Abandoned bucket, destroy */
    if (htable->buckets[i] != NULL) {
      ares_llist_destroy(htable->buckets[i]);
      htable->buckets[i] = NULL;
    }
  }

  /* We have guaranteed all the buckets have either been moved or destroyed,
   * so we just call ares_free() on the array and swap out the pointer */
  ares_free(htable->buckets);
  htable->buckets = buckets;
  buckets         = NULL;
  rv              = ARES_TRUE;

done:
  ares_free(buckets);
  /* destroy any unused preallocated buckets */
  ares_htable_buckets_destroy(prealloc_llist, (unsigned int)prealloc_llist_len,
                              ARES_FALSE);

  /* On failure, we need to restore the htable size */
  if (rv != ARES_TRUE) {
    htable->size = old_size; /* LCOV_EXCL_LINE */
  }

  return rv;
}

ares_bool_t ares_htable_insert(ares_htable_t *htable, void *bucket)
{
  unsigned int       idx  = 0;
  ares_llist_node_t *node = NULL;
  const void        *key  = NULL;

  if (htable == NULL || bucket == NULL) {
    return ARES_FALSE;
  }


  key = htable->bucket_key(bucket);
  idx = ares_htable_idx(htable, key);

  /* See if we have a matching bucket already, if so, replace it */
  node = ares_htable_find(htable, idx, key);
  if (node != NULL) {
    ares_llist_node_replace(node, bucket);
    return ARES_TRUE;
  }

  /* Check to see if we should rehash because likelihood of collisions has
   * increased beyond our threshold */
  if (htable->num_keys + 1 >
      (htable->size * ARES__HTABLE_EXPAND_PERCENT) / 100) {
    if (!ares_htable_expand(htable)) {
      return ARES_FALSE; /* LCOV_EXCL_LINE */
    }
    /* If we expanded, need to calculate a new index */
    idx = ares_htable_idx(htable, key);
  }

  /* We lazily allocate the linked list */
  if (htable->buckets[idx] == NULL) {
    htable->buckets[idx] = ares_llist_create(htable->bucket_free);
    if (htable->buckets[idx] == NULL) {
      return ARES_FALSE;
    }
  }

  node = ares_llist_insert_first(htable->buckets[idx], bucket);
  if (node == NULL) {
    return ARES_FALSE;
  }

  /* Track collisions for rehash stability */
  if (ares_llist_len(htable->buckets[idx]) > 1) {
    htable->num_collisions++;
  }

  htable->num_keys++;

  return ARES_TRUE;
}

void *ares_htable_get(const ares_htable_t *htable, const void *key)
{
  unsigned int idx;

  if (htable == NULL || key == NULL) {
    return NULL;
  }

  idx = ares_htable_idx(htable, key);

  return ares_llist_node_val(ares_htable_find(htable, idx, key));
}

ares_bool_t ares_htable_remove(ares_htable_t *htable, const void *key)
{
  ares_llist_node_t *node;
  unsigned int       idx;

  if (htable == NULL || key == NULL) {
    return ARES_FALSE;
  }

  idx  = ares_htable_idx(htable, key);
  node = ares_htable_find(htable, idx, key);
  if (node == NULL) {
    return ARES_FALSE;
  }

  htable->num_keys--;

  /* Reduce collisions */
  if (ares_llist_len(ares_llist_node_parent(node)) > 1) {
    htable->num_collisions--;
  }

  ares_llist_node_destroy(node);
  return ARES_TRUE;
}

size_t ares_htable_num_keys(const ares_htable_t *htable)
{
  if (htable == NULL) {
    return 0;
  }
  return htable->num_keys;
}

unsigned int ares_htable_hash_FNV1a(const unsigned char *key, size_t key_len,
                                    unsigned int seed)
{
  unsigned int hv = seed ^ 2166136261U;
  size_t       i;

  for (i = 0; i < key_len; i++) {
    hv ^= (unsigned int)key[i];
    /* hv *= 16777619 (0x01000193) */
    hv += (hv << 1) + (hv << 4) + (hv << 7) + (hv << 8) + (hv << 24);
  }

  return hv;
}

/* Case insensitive version, meant for ASCII strings */
unsigned int ares_htable_hash_FNV1a_casecmp(const unsigned char *key,
                                            size_t key_len, unsigned int seed)
{
  unsigned int hv = seed ^ 2166136261U;
  size_t       i;

  for (i = 0; i < key_len; i++) {
    hv ^= (unsigned int)ares_tolower(key[i]);
    /* hv *= 16777619 (0x01000193) */
    hv += (hv << 1) + (hv << 4) + (hv << 7) + (hv << 8) + (hv << 24);
  }

  return hv;
}

/* SipHash-2-4 by Jean-Philippe Aumasson and Daniel J. Bernstein, written from
 * "SipHash: a fast short-input PRF"
 * (https://www.aumasson.jp/siphash/siphash.pdf) and checked against the test
 * vectors of the reference implementation (https://github.com/veorq/SipHash,
 * available under MIT or CC0-1.0). */
#define SIPHASH_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))

#define SIPHASH_CONST(hi, lo) \
  (((ares_uint64_t)(hi) << 32) | (ares_uint64_t)(lo))

#define SIPHASH_ROUND(v0, v1, v2, v3) \
  do {                                \
    (v0) += (v1);                     \
    (v1)  = SIPHASH_ROTL(v1, 13);     \
    (v1) ^= (v0);                     \
    (v0)  = SIPHASH_ROTL(v0, 32);     \
    (v2) += (v3);                     \
    (v3)  = SIPHASH_ROTL(v3, 16);     \
    (v3) ^= (v2);                     \
    (v0) += (v3);                     \
    (v3)  = SIPHASH_ROTL(v3, 21);     \
    (v3) ^= (v0);                     \
    (v2) += (v1);                     \
    (v1)  = SIPHASH_ROTL(v1, 17);     \
    (v1) ^= (v2);                     \
    (v2)  = SIPHASH_ROTL(v2, 32);     \
  } while (0)

/* Case insensitive version, meant for ASCII strings */
ares_uint64_t ares_htable_hash_siphash_casecmp(const unsigned char *key,
                                               size_t               key_len,
                                               const unsigned char *secret)
{
  ares_uint64_t k0 = 0;
  ares_uint64_t k1 = 0;
  ares_uint64_t v0;
  ares_uint64_t v1;
  ares_uint64_t v2;
  ares_uint64_t v3;
  ares_uint64_t block = 0;
  size_t        i;

  /* SipHash reads all words as little endian.  Put them together from single
   * bytes, so that the byte order and alignment of the system don't matter. */
  for (i = 0; i < 8; i++) {
    k0 |= (ares_uint64_t)secret[i] << (8 * i);
    k1 |= (ares_uint64_t)secret[i + 8] << (8 * i);
  }

  v0 = k0 ^ SIPHASH_CONST(0x736f6d65U, 0x70736575U);
  v1 = k1 ^ SIPHASH_CONST(0x646f7261U, 0x6e646f6dU);
  v2 = k0 ^ SIPHASH_CONST(0x6c796765U, 0x6e657261U);
  v3 = k1 ^ SIPHASH_CONST(0x74656462U, 0x79746573U);

  for (i = 0; i < key_len; i++) {
    block |= (ares_uint64_t)ares_tolower(key[i]) << (8 * (i % 8));
    if (i % 8 == 7) {
      v3 ^= block;
      SIPHASH_ROUND(v0, v1, v2, v3);
      SIPHASH_ROUND(v0, v1, v2, v3);
      v0    ^= block;
      block  = 0;
    }
  }

  /* The last block holds the remaining bytes and the low byte of the length */
  block |= (ares_uint64_t)(key_len & 0xFF) << 56;
  v3    ^= block;
  SIPHASH_ROUND(v0, v1, v2, v3);
  SIPHASH_ROUND(v0, v1, v2, v3);
  v0 ^= block;

  v2 ^= 0xFF;
  SIPHASH_ROUND(v0, v1, v2, v3);
  SIPHASH_ROUND(v0, v1, v2, v3);
  SIPHASH_ROUND(v0, v1, v2, v3);
  SIPHASH_ROUND(v0, v1, v2, v3);

  return v0 ^ v1 ^ v2 ^ v3;
}

ARES_UNSAFE_BUFFERS_END
