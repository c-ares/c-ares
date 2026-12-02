/* MIT License
 *
 * Copyright (c) 2024 Brad House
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
#include "ares_dns_private.h"

typedef struct {
  unsigned char *data;
  size_t         len;
} multistring_data_t;

struct ares_dns_multistring {
  /*! Concatenation of all strings.  A NULL terminator is kept just past the
   *  data whenever it is non-empty.  It is updated by every function that
   *  modifies the strings, never by readers, so that
   *  ares_dns_multistring_combined() does not modify the object as it may be
   *  called concurrently via const accessors such as ares_dns_rr_get_bin()
   *  (Issue #1440). */
  ares_buf_t   *combined;
  /*! Length of the prefix of combined belonging to removed strings */
  size_t        combined_offset;
  /*! Data making up strings */
  ares_array_t *strs; /*!< multistring_data_t type */
};

static void ares_dns_multistring_free_cb(void *arg)
{
  multistring_data_t *data = arg;
  if (data == NULL) {
    return;
  }
  ares_free(data->data);
}

ares_dns_multistring_t *ares_dns_multistring_create(void)
{
  ares_dns_multistring_t *strs = ares_malloc_zero(sizeof(*strs));
  if (strs == NULL) {
    return NULL;
  }

  strs->strs =
    ares_array_create(sizeof(multistring_data_t), ares_dns_multistring_free_cb);
  if (strs->strs == NULL) {
    goto fail;
  }

  strs->combined = ares_buf_create();
  if (strs->combined == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return strs;

fail:
  ares_dns_multistring_destroy(strs);
  return NULL;
}

/* Append str to the combined string followed by a NULL terminator that is
 * not part of the data, so the next append overwrites it.  Writes only within
 * the span returned by ares_buf_append_start(), and on failure the combined
 * string is unchanged. */
static ares_status_t
  ares_dns_multistring_combined_append(ares_buf_t          *combined,
                                       const unsigned char *str, size_t len)
{
  unsigned char *ptr;
  size_t         reserve_len;

  /* ares_buf_append_start() adds 1 byte of its own, which must not overflow */
  if (len > SIZE_MAX - 2) {
    return ARES_ENOMEM;
  }
  reserve_len = len + 1;

  ptr = ares_buf_append_start(combined, &reserve_len);
  if (ptr == NULL) {
    return ARES_ENOMEM;
  }

  if (len != 0) {
    memcpy(ptr, str, len);
  }
  ptr[len] = 0;
  ares_buf_append_finish(combined, len);
  return ARES_SUCCESS;
}

/* Remove cut_len bytes at offset pos from the combined string in place, by
 * moving the remaining data within the span returned by
 * ares_buf_append_start().  Never allocates, as at least as many bytes as it
 * requests were already in use. */
static void ares_dns_multistring_combined_cut(ares_buf_t *combined, size_t pos,
                                              size_t cut_len)
{
  size_t         tail_len = ares_buf_len(combined) - pos - cut_len;
  size_t         span_len = tail_len + 1;
  unsigned char *ptr;

  ares_buf_set_length(combined, pos);
  ptr = ares_buf_append_start(combined, &span_len);
  if (ptr == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  memmove(ptr, ptr + cut_len, tail_len);
  ptr[tail_len] = 0;
  ares_buf_append_finish(combined, tail_len);
}

/* Build a new combined string from the current strings, with the string at
 * idx replaced by str/len.  The object is not modified. */
static ares_status_t
  ares_dns_multistring_build_combined(const ares_dns_multistring_t *strs,
                                      size_t idx, const unsigned char *str,
                                      size_t len, ares_buf_t **combined)
{
  ares_buf_t   *buf    = ares_buf_create();
  ares_status_t status = ARES_ENOMEM;
  size_t        i;

  *combined = NULL;

  if (buf == NULL) {
    goto done;
  }

  for (i = 0; i < ares_array_len(strs->strs); i++) {
    const multistring_data_t *data = ares_array_at_const(strs->strs, i);
    if (i == idx) {
      status = ares_dns_multistring_combined_append(buf, str, len);
    } else if (data == NULL) {
      status = ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
    } else {
      status = ares_dns_multistring_combined_append(buf, data->data, data->len);
    }
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  *combined = buf;
  buf       = NULL;
  status    = ARES_SUCCESS;

done:
  ares_buf_destroy(buf);
  return status;
}

void ares_dns_multistring_clear(ares_dns_multistring_t *strs)
{
  if (strs == NULL) {
    return;
  }

  while (ares_array_len(strs->strs)) {
    ares_array_remove_last(strs->strs);
  }

  /* Truncating never allocates, an empty value needs no terminator */
  if (ares_buf_len(strs->combined) != 0) {
    ares_buf_set_length(strs->combined, 0);
  }
  strs->combined_offset = 0;
}

void ares_dns_multistring_destroy(ares_dns_multistring_t *strs)
{
  if (strs == NULL) {
    return;
  }
  ares_array_destroy(strs->strs);
  ares_buf_destroy(strs->combined);
  ares_free(strs);
}

ares_status_t ares_dns_multistring_swap_own(ares_dns_multistring_t *strs,
                                            size_t idx, unsigned char *str,
                                            size_t len)
{
  multistring_data_t *data;
  ares_buf_t         *combined = NULL;
  ares_status_t       status;

  if (strs == NULL || str == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  data = ares_array_at(strs->strs, idx);
  if (data == NULL) {
    return ARES_EFORMERR;
  }

  /* Build the new combined string first so nothing changes on failure */
  status = ares_dns_multistring_build_combined(strs, idx, str, len, &combined);
  if (status != ARES_SUCCESS) {
    return status;
  }

  ares_free(data->data);
  data->data = str;
  data->len  = len;

  ares_buf_destroy(strs->combined);
  strs->combined        = combined;
  strs->combined_offset = 0;
  return ARES_SUCCESS;
}

ares_status_t ares_dns_multistring_del(ares_dns_multistring_t *strs, size_t idx)
{
  const multistring_data_t *data;
  size_t                    pos;
  size_t                    i;

  if (strs == NULL) {
    return ARES_EFORMERR;
  }

  data = ares_array_at_const(strs->strs, idx);
  if (data == NULL) {
    return ARES_EFORMERR;
  }

  /* Removal never allocates, so it can't fail.  Removing the first string
   * only skips its bytes, like ares_array does for its first member.  The
   * skipped bytes are reclaimed once they exceed the remaining data. */
  if (idx == 0) {
    strs->combined_offset += data->len;
  } else {
    /* Count back from the end, so removing the last string is constant time */
    pos = ares_buf_len(strs->combined);
    for (i = idx; i < ares_array_len(strs->strs); i++) {
      pos -=
        ((const multistring_data_t *)ares_array_at_const(strs->strs, i))->len;
    }
    ares_dns_multistring_combined_cut(strs->combined, pos, data->len);
  }

  if (strs->combined_offset != 0 &&
      strs->combined_offset >=
        ares_buf_len(strs->combined) - strs->combined_offset) {
    ares_dns_multistring_combined_cut(strs->combined, 0, strs->combined_offset);
    strs->combined_offset = 0;
  }

  return ares_array_remove_at(strs->strs, idx);
}

ares_status_t ares_dns_multistring_add_own(ares_dns_multistring_t *strs,
                                           unsigned char *str, size_t len)
{
  multistring_data_t *data        = NULL;
  unsigned char      *placeholder = NULL;
  ares_status_t       status;

  if (strs == NULL) {
    return ARES_EFORMERR;
  }

  /* NOTE: its ok to have an empty string added */
  if (str == NULL && len != 0) {
    return ARES_EFORMERR;
  }

  /* Issue #921, ares_dns_multistring_get() doesn't have a way to indicate
   * success or fail on a zero-length string which is actually valid.  So we
   * are going to allocate a 1-byte buffer to use as a placeholder in this
   * case */
  if (str == NULL) {
    placeholder = ares_malloc_zero(1);
    if (placeholder == NULL) {
      return ARES_ENOMEM;
    }
  }

  status = ares_array_insert_last((void **)&data, strs->strs);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* On failure the combined string is unchanged, so any pointer previously
   * returned by ares_dns_multistring_combined() stays valid. */
  status = ares_dns_multistring_combined_append(strs->combined, str, len);
  if (status != ARES_SUCCESS) {
    data->data = NULL;
    ares_array_remove_last(strs->strs);
    goto done;
  }

  data->data  = (str == NULL) ? placeholder : str;
  data->len   = len;
  placeholder = NULL;

done:
  ares_free(placeholder);
  return status;
}

size_t ares_dns_multistring_cnt(const ares_dns_multistring_t *strs)
{
  if (strs == NULL) {
    return 0;
  }
  return ares_array_len(strs->strs);
}

const unsigned char *
  ares_dns_multistring_get(const ares_dns_multistring_t *strs, size_t idx,
                           size_t *len)
{
  const multistring_data_t *data;

  if (strs == NULL || len == NULL) {
    return NULL;
  }

  data = ares_array_at_const(strs->strs, idx);
  if (data == NULL) {
    return NULL;
  }

  *len = data->len;
  return data->data;
}

const unsigned char *
  ares_dns_multistring_combined(const ares_dns_multistring_t *strs, size_t *len)
{
  static const unsigned char empty[1] = { 0 };
  const unsigned char       *ptr;

  if (strs == NULL || len == NULL) {
    return NULL;
  }

  /* NULL terminated, the terminator is kept just past the data */
  ptr = ares_buf_peek(strs->combined, len);
  if (ptr == NULL || *len == strs->combined_offset) {
    *len = 0;
    return empty;
  }
  *len -= strs->combined_offset;
  return ptr + strs->combined_offset;
}

ares_status_t ares_dns_multistring_parse_buf(ares_buf_t *buf,
                                             size_t      remaining_len,
                                             ares_dns_multistring_t **strs,
                                             ares_bool_t validate_printable)
{
  unsigned char len;
  ares_status_t status   = ARES_EBADRESP;
  size_t        orig_len = ares_buf_len(buf);

  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  if (remaining_len == 0) {
    return ARES_EBADRESP;
  }

  if (strs != NULL) {
    *strs = ares_dns_multistring_create();
    if (*strs == NULL) {
      return ARES_ENOMEM;
    }
  }

  while (orig_len - ares_buf_len(buf) < remaining_len) {
    status = ares_buf_fetch_bytes(buf, &len, 1);
    if (status != ARES_SUCCESS) {
      break; /* LCOV_EXCL_LINE: DefensiveCoding */
    }


    /* When used by the _str() parser, it really needs to be validated to
     * be a valid printable ascii string.  Do that here */
    if (len && validate_printable && ares_buf_len(buf) >= len) {
      size_t      mylen;
      const char *data = (const char *)ares_buf_peek(buf, &mylen);
      if (!ares_str_isprint(data, len)) {
        status = ARES_EBADSTR;
        break;
      }
    }

    if (strs != NULL) {
      unsigned char *data = NULL;
      if (len) {
        status = ares_buf_fetch_bytes_dup(buf, len, ARES_TRUE, &data);
        if (status != ARES_SUCCESS) {
          break;
        }
      }
      status = ares_dns_multistring_add_own(*strs, data, len);
      if (status != ARES_SUCCESS) {
        ares_free(data);
        break;
      }
    } else {
      status = ares_buf_consume(buf, len);
      if (status != ARES_SUCCESS) {
        break;
      }
    }
  }

  if (status != ARES_SUCCESS && strs != NULL) {
    ares_dns_multistring_destroy(*strs);
    *strs = NULL;
  }

  return status;
}
