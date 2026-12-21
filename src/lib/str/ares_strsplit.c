/* MIT License
 *
 * Copyright (c) 2018 John Schember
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

void ares_strsplit_free(char **elms, size_t num_elm)
{
  ares_free_array(elms, num_elm, ares_free);
}

ares_status_t ares_str_array_append(ares_array_t **arr, const char *str)
{
  ares_status_t status;
  char         *copy;
  ares_array_t *out;

  if (arr == NULL) {
    return ARES_EFORMERR;
  }
  out = *arr;
  if (out == NULL) {
    out = ares_array_create(sizeof(char *), ares_free_str_member);
    if (out == NULL) {
      return ARES_ENOMEM;
    }
  }

  copy   = ares_strdup(str);
  status = copy == NULL ? ARES_ENOMEM : ares_array_insertdata_last(out, &copy);
  if (status != ARES_SUCCESS) {
    ares_free(copy);
    if (*arr == NULL) {
      ares_array_destroy(out);
    }
    return status;
  }
  *arr = out;
  return ARES_SUCCESS;
}

const char *ares_str_array_at(const ares_array_t *arr, size_t idx)
{
  char * const *entry = ares_array_at_const(arr, idx);
  return entry == NULL ? NULL : *entry;
}

ares_status_t ares_strsplit_array(const char *in, const char *delms,
                                  ares_array_t **arr)
{
  ares_status_t status;
  ares_buf_t   *buf = NULL;

  if (arr != NULL) {
    *arr = NULL;
  }

  if (delms == NULL || *delms == 0 || arr == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* A zero-length buffer cannot be created, and NULL/empty holds no entries */
  if (in == NULL || *in == 0) {
    return ARES_SUCCESS;
  }

  buf = ares_buf_create_const((const unsigned char *)in, ares_strlen(in));
  if (buf == NULL) {
    return ARES_ENOMEM;
  }

  /* UTF8 is permitted since every current consumer splits search domain
   * lists, which may contain unicode (IDN) entries that are converted to
   * their punycode form after splitting */
  status = ares_buf_split_str_array(
    buf, (const unsigned char *)delms, ares_strlen(delms),
    ARES_BUF_SPLIT_NO_DUPLICATES | ARES_BUF_SPLIT_CASE_INSENSITIVE |
      ARES_BUF_SPLIT_UTF8,
    0, arr);
  ares_buf_destroy(buf);

  if (status == ARES_ENOMEM) {
    return ARES_ENOMEM;
  }

  /* Input with no usable entries (delimiters only, or invalid UTF-8) yields
   * zero elements without failing configuration loading. */
  if (status != ARES_SUCCESS || ares_array_len(*arr) == 0) {
    ares_array_destroy(*arr);
    *arr = NULL;
  }

  return ARES_SUCCESS;
}

ares_status_t ares_strsplit_status(const char *in, const char *delms,
                                   char ***elms, size_t *num_elm)
{
  ares_status_t status;
  ares_array_t *arr = NULL;

  if (elms != NULL) {
    *elms = NULL;
  }
  if (num_elm != NULL) {
    *num_elm = 0;
  }

  if (elms == NULL || num_elm == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  status = ares_strsplit_array(in, delms, &arr);
  if (status != ARES_SUCCESS || arr == NULL) {
    return status;
  }

  *elms = ares_array_finish(arr, num_elm);
  return ARES_SUCCESS;
}

char **ares_strsplit(const char *in, const char *delms, size_t *num_elm)
{
  char        **out = NULL;
  ares_status_t status;

  status = ares_strsplit_status(in, delms, &out, num_elm);
  if (status != ARES_SUCCESS) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return out;
}
