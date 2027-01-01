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
#ifndef __ARES__HTABLE_BINVP_H
#define __ARES__HTABLE_BINVP_H

#include "ares.h"

/*! \addtogroup ares_htable_binvp HashTable with binary Key and void pointer
 * Value
 *
 * This data structure wraps the base ares_htable data structure in order to
 * split the key and value data types as a variable-length byte string and
 * void pointer, respectively.  Keys are equal when they have the same length
 * and the same bytes, embedded zero bytes included.  A zero-length key is valid
 * and may be passed as NULL.
 *
 * The table does not copy a key, it borrows the caller's.  The key must stay
 * valid and unchanged until its entry is removed or replaced, or the table is
 * destroyed.  The table never frees it.
 *
 * Ported from c-ares pull request #1308 by Cameron Crippen.
 *
 * Average time complexity, apart from hashing and comparing the key, which is
 * linear in its length:
 *  - Insert: O(1)
 *  - Search: O(1)
 *  - Delete: O(1)
 *
 * @{
 */

struct ares_htable_binvp;

/*! Opaque data type for binary key, void pointer hash table implementation */
typedef struct ares_htable_binvp ares_htable_binvp_t;

/*! Callback to free value stored in hashtable
 *
 *  \param[in] val  user-supplied value
 */
typedef void (*ares_htable_binvp_val_free_t)(void *val);

/*! Destroy hashtable
 *
 *  \param[in] htable  Initialized hashtable
 */
CARES_EXTERN void ares_htable_binvp_destroy(ares_htable_binvp_t *htable);

/*! Create binary key, void pointer value hash table
 *
 *  \param[in] val_free  Optional. Call back to free user-supplied value.  If
 *                       NULL it is expected the caller will clean up any user
 *                       supplied values.
 */
CARES_EXTERN ares_htable_binvp_t *
  ares_htable_binvp_create(ares_htable_binvp_val_free_t val_free);

/*! Insert key/value into hash table.  A value already stored under the same
 *  key is replaced and freed with val_free.  The entry then borrows the new
 *  key, and the table no longer uses the old one.
 *
 *  \param[in] htable   Initialized hash table
 *  \param[in] key      key to associate with value.  Borrowed on success: it
 *                      must stay valid and unchanged for as long as the entry
 *                      uses it.  May be NULL if key_len is 0.
 *  \param[in] key_len  length of key in bytes
 *  \param[in] val      value to store (takes ownership). May be NULL.
 *  \return ARES_TRUE on success, ARES_FALSE on invalid input or out of memory
 */
CARES_EXTERN ares_bool_t ares_htable_binvp_insert(ares_htable_binvp_t *htable,
                                                  const unsigned char *key,
                                                  size_t key_len, void *val);

/*! Retrieve value from hashtable based on key
 *
 *  \param[in]  htable   Initialized hash table
 *  \param[in]  key      key to use to search.  May be NULL if key_len is 0.
 *  \param[in]  key_len  length of key in bytes
 *  \param[out] val      Optional.  Pointer to store value.
 *  \return ARES_TRUE on success, ARES_FALSE on failure
 */
CARES_EXTERN ares_bool_t
  ares_htable_binvp_get(const ares_htable_binvp_t *htable,
                        const unsigned char *key, size_t key_len, void **val);

/*! Retrieve value from hashtable directly as return value.  Caveat to this
 *  function over ares_htable_binvp_get() is that if a NULL value is stored
 *  you cannot determine if the key is not found or the value is NULL.
 *
 *  \param[in] htable   Initialized hash table
 *  \param[in] key      key to use to search.  May be NULL if key_len is 0.
 *  \param[in] key_len  length of key in bytes
 *  \return value associated with key in hashtable or NULL
 */
CARES_EXTERN void *
  ares_htable_binvp_get_direct(const ares_htable_binvp_t *htable,
                               const unsigned char *key, size_t key_len);

/*! Remove a value from the hashtable by key
 *
 *  \param[in] htable   Initialized hash table
 *  \param[in] key      key to use to search.  May be NULL if key_len is 0.
 *  \param[in] key_len  length of key in bytes
 *  \return ARES_TRUE if found, ARES_FALSE if not
 */
CARES_EXTERN ares_bool_t ares_htable_binvp_remove(ares_htable_binvp_t *htable,
                                                  const unsigned char *key,
                                                  size_t               key_len);

/*! Retrieve the number of keys stored in the hash table
 *
 *  \param[in] htable  Initialized hash table
 *  \return count
 */
CARES_EXTERN size_t
  ares_htable_binvp_num_keys(const ares_htable_binvp_t *htable);

/*! @} */

#endif /* __ARES__HTABLE_BINVP_H */
