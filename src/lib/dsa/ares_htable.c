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
#include "ares_array.h"
#include "ares_llist.h"
#include "ares_htable.h"

#define ARES__HTABLE_MAX_BUCKETS    (1U << 24)
#define ARES__HTABLE_MIN_BUCKETS    (1U << 4)
#define ARES__HTABLE_EXPAND_PERCENT 75

struct ares_htable {
  ares_htable_hashfunc_t    hash;
  ares_htable_bucket_key_t  bucket_key;
  ares_htable_bucket_free_t bucket_free;
  ares_htable_key_eq_t      key_eq;
  unsigned int              seed;
  size_t                    num_keys;
  size_t                    num_collisions;
  /* NOTE: if we converted buckets into ares_slist_t we could guarantee on
   *       hash collisions we would have O(log n) worst case insert and search
   *       performance.  (We'd also need to make key_eq into a key_cmp to
   *       support sort).  That said, risk with a random hash seed is near zero,
   *       and ares_slist_t is heavier weight, so I think using ares_llist_t
   *       is an overall win.
   * Array of ares_llist_t *, a member is NULL until its bucket is first used.
   * The length is always a power of 2, and is the size of the hashtable. */
  ares_array_t             *buckets;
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
   * doesn't have to be super secure, just quick.  Likelihood of a hash
   * collision attack is very low with a small amount of effort */
  seed ^= (unsigned int)((size_t)htable & 0xFFFFFFFF);
  seed ^= (unsigned int)((size_t)&seed & 0xFFFFFFFF);
  seed ^= (unsigned int)(((ares_uint64_t)t) & 0xFFFFFFFF);
  return seed;
#endif
}

/*! Destructor for a member of a bucket list, an empty bucket is NULL */
static void ares_htable_bucket_destroy(void *member)
{
  ares_llist_t **bucket = member;

  ares_llist_destroy(*bucket);
}

/*! Create a bucket list with every bucket empty.
 *
 *  \param[in] size  Number of buckets
 *  \return bucket list, or NULL on out of memory
 */
static ares_array_t *ares_htable_buckets_create(size_t size)
{
  ares_array_t *buckets =
    ares_array_create(sizeof(ares_llist_t *), ares_htable_bucket_destroy);

  if (buckets == NULL) {
    return NULL;
  }

  if (ares_array_append_zero(buckets, size) != ARES_SUCCESS) {
    ares_array_destroy(buckets);
    return NULL;
  }

  return buckets;
}

/*! Fetch the list held in a bucket.
 *
 *  \param[in] buckets  Bucket list
 *  \param[in] idx      Index of the bucket
 *  \return list, or NULL if the bucket is empty or doesn't exist
 */
static ares_llist_t *ares_htable_bucket_get(const ares_array_t *buckets,
                                            size_t              idx)
{
  ares_llist_t * const *bucket = ares_array_at_const(buckets, idx);

  if (bucket == NULL) {
    return NULL; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return *bucket;
}

void ares_htable_destroy(ares_htable_t *htable)
{
  if (htable == NULL) {
    return;
  }
  ares_array_destroy(htable->buckets);
  ares_free(htable);
}

ares_htable_t *ares_htable_create(ares_htable_hashfunc_t    hash_func,
                                  ares_htable_bucket_key_t  bucket_key,
                                  ares_htable_bucket_free_t bucket_free,
                                  ares_htable_key_eq_t      key_eq)
{
  ares_htable_t *htable = NULL;

  if (hash_func == NULL || bucket_key == NULL || bucket_free == NULL ||
      key_eq == NULL) {
    goto fail;
  }

  htable = ares_malloc_zero(sizeof(*htable));
  if (htable == NULL) {
    goto fail;
  }

  htable->hash        = hash_func;
  htable->bucket_key  = bucket_key;
  htable->bucket_free = bucket_free;
  htable->key_eq      = key_eq;
  htable->seed        = ares_htable_generate_seed(htable);
  htable->buckets     = ares_htable_buckets_create(ARES__HTABLE_MIN_BUCKETS);

  if (htable->buckets == NULL) {
    goto fail;
  }

  return htable;

fail:
  ares_htable_destroy(htable);
  return NULL;
}

const void **ares_htable_all_buckets(const ares_htable_t *htable, size_t *num)
{
  ares_array_t *out = NULL;
  size_t        i;

  if (htable == NULL || num == NULL) {
    return NULL; /* LCOV_EXCL_LINE */
  }

  *num = 0;

  if (htable->num_keys == 0) {
    return NULL;
  }

  out = ares_array_create(sizeof(const void *), NULL);
  if (out == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (ares_array_set_size(out, htable->num_keys) != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < ares_array_len(htable->buckets); i++) {
    ares_llist_node_t *node;
    for (node =
           ares_llist_node_first(ares_htable_bucket_get(htable->buckets, i));
         node != NULL; node = ares_llist_node_next(node)) {
      const void *val = ares_llist_node_val(node);

      if (ares_array_insertdata_last(out, &val) != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: DefensiveCoding */
      }
    }
  }

  return ares_array_finish(out, num);

fail:
  ares_array_destroy(out); /* LCOV_EXCL_LINE: OutOfMemory */
  return NULL;             /* LCOV_EXCL_LINE: OutOfMemory */
}

/*! Grabs the index of the bucket a key belongs to in a bucket list.  This is
 *  the hash of the key reduced to the size of the bucket list.  We are doing
 *  "hash & (size - 1)" since we are guaranteeing a power of 2 for size. This is
 *  equivalent to "hash % size", but should be more efficient.
 *
 *  \param[in] htable   Hashtable, for its hash function and seed
 *  \param[in] buckets  Bucket list
 *  \param[in] key      Key to hash
 *  \return index of the bucket
 */
static size_t ares_htable_idx(const ares_htable_t *htable,
                              const ares_array_t *buckets, const void *key)
{
  return htable->hash(key, htable->seed) & (ares_array_len(buckets) - 1);
}

static ares_llist_node_t *ares_htable_find(const ares_htable_t *htable,
                                           size_t idx, const void *key)
{
  ares_llist_node_t *node = NULL;

  for (node =
         ares_llist_node_first(ares_htable_bucket_get(htable->buckets, idx));
       node != NULL; node = ares_llist_node_next(node)) {
    if (htable->key_eq(key, htable->bucket_key(ares_llist_node_val(node)))) {
      break;
    }
  }

  return node;
}

static ares_bool_t ares_htable_expand(ares_htable_t *htable)
{
  ares_array_t *buckets  = NULL;
  ares_array_t *prealloc = NULL;
  size_t        old_size = ares_array_len(htable->buckets);
  size_t        i;
  ares_bool_t   rv = ARES_FALSE;

  /* Not a failure, just won't expand */
  if (old_size == ARES__HTABLE_MAX_BUCKETS) {
    return ARES_TRUE; /* LCOV_EXCL_LINE */
  }

  /* We must pre-allocate all memory we'll need before moving entries to the
   * new hash array.  Otherwise if there's a memory allocation failure in the
   * middle, we wouldn't be able to recover. */
  buckets = ares_htable_buckets_create(old_size << 1);
  if (buckets == NULL) {
    goto done; /* LCOV_EXCL_LINE */
  }

  /* The maximum number of new llists we'll need is the number of collisions
   * that were recorded */
  if (htable->num_collisions) {
    prealloc = ares_htable_buckets_create(htable->num_collisions);
    if (prealloc == NULL) {
      goto done; /* LCOV_EXCL_LINE */
    }
  }
  for (i = 0; i < ares_array_len(prealloc); i++) {
    ares_llist_t **list = ares_array_at(prealloc, i);

    *list = ares_llist_create(htable->bucket_free);
    if (*list == NULL) {
      goto done;
    }
  }

  /* Iterate across all buckets and move the entries to the new buckets */
  htable->num_collisions = 0;
  for (i = 0; i < old_size; i++) {
    ares_llist_t     **src = ares_array_at(htable->buckets, i);
    ares_llist_node_t *node;

    /* Move one entry at a time off the front of the source bucket */
    while ((node = ares_llist_node_first(*src)) != NULL) {
      const void *val = ares_llist_node_val(node);
      size_t idx = ares_htable_idx(htable, buckets, htable->bucket_key(val));
      ares_llist_t **dest = ares_array_at(buckets, idx);

      /* Fast path optimization (most likely case), this is the only entry (or
       * the last one left) in the source, and the destination is empty, so just
       * move the bucket over */
      if (*dest == NULL && ares_llist_len(*src) == 1) {
        *dest = *src;
        *src  = NULL;
        break;
      }

      if (*dest == NULL) {
        /* Grab one off our preallocated list.  There is always one left, but
         * static analysis doesn't know */
        if (ares_array_claim_at(dest, sizeof(*dest), prealloc,
                                ares_array_len(prealloc) - 1) != ARES_SUCCESS) {
          goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
        }
      } else {
        /* Collision occurred since the bucket wasn't empty */
        htable->num_collisions++;
      }

      ares_llist_node_mvparent_first(node, *dest);
    }
  }

  /* Every entry has been moved, so this only destroys the emptied lists that
   * were not reused */
  ares_array_destroy(htable->buckets);
  htable->buckets = buckets;
  buckets         = NULL;
  rv              = ARES_TRUE;

done:
  ares_array_destroy(buckets);
  /* destroy any unused preallocated buckets */
  ares_array_destroy(prealloc);

  return rv;
}

ares_bool_t ares_htable_insert(ares_htable_t *htable, void *bucket)
{
  size_t             idx  = 0;
  ares_llist_node_t *node = NULL;
  const void        *key  = NULL;
  ares_llist_t     **list = NULL;

  if (htable == NULL || bucket == NULL) {
    return ARES_FALSE;
  }


  key = htable->bucket_key(bucket);
  idx = ares_htable_idx(htable, htable->buckets, key);

  /* See if we have a matching bucket already, if so, replace it */
  node = ares_htable_find(htable, idx, key);
  if (node != NULL) {
    ares_llist_node_replace(node, bucket);
    return ARES_TRUE;
  }

  /* Check to see if we should rehash because likelihood of collisions has
   * increased beyond our threshold */
  if (htable->num_keys + 1 >
      (ares_array_len(htable->buckets) * ARES__HTABLE_EXPAND_PERCENT) / 100) {
    if (!ares_htable_expand(htable)) {
      return ARES_FALSE; /* LCOV_EXCL_LINE */
    }
    /* If we expanded, need to calculate a new index */
    idx = ares_htable_idx(htable, htable->buckets, key);
  }

  list = ares_array_at(htable->buckets, idx);
  if (list == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* We lazily allocate the linked list */
  if (*list == NULL) {
    *list = ares_llist_create(htable->bucket_free);
    if (*list == NULL) {
      return ARES_FALSE;
    }
  }

  node = ares_llist_insert_first(*list, bucket);
  if (node == NULL) {
    return ARES_FALSE;
  }

  /* Track collisions for rehash stability */
  if (ares_llist_len(*list) > 1) {
    htable->num_collisions++;
  }

  htable->num_keys++;

  return ARES_TRUE;
}

void *ares_htable_get(const ares_htable_t *htable, const void *key)
{
  size_t idx;

  if (htable == NULL || key == NULL) {
    return NULL;
  }

  idx = ares_htable_idx(htable, htable->buckets, key);

  return ares_llist_node_val(ares_htable_find(htable, idx, key));
}

ares_bool_t ares_htable_remove(ares_htable_t *htable, const void *key)
{
  ares_llist_node_t *node;
  size_t             idx;

  if (htable == NULL || key == NULL) {
    return ARES_FALSE;
  }

  idx  = ares_htable_idx(htable, htable->buckets, key);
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
