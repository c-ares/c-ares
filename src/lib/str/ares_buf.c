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
#include "ares_buf.h"
#include <limits.h>
#ifdef HAVE_STDINT_H
#  include <stdint.h>
#endif

/* ares_buf is the bounds-checked buffer primitive that the rest of the library
 * uses instead of raw buffers, so its implementation is where the raw buffer
 * access lives.  Every access is checked against the lengths and offsets the
 * ares_buf_t itself keeps. */
ARES_UNSAFE_BUFFERS_BEGIN

struct ares_buf {
  /*! pointer to start of data buffer */
  const unsigned char * ARES_COUNTED_BY(data_len) data;
  size_t data_len; /*!< total size of data in buffer */

  /*! Pointer to allocated data buffer, not used for const buffers */
  unsigned char * ARES_COUNTED_BY(alloc_buf_len) alloc_buf;
  size_t alloc_buf_len; /*!< Size of allocated data buffer */

  size_t offset;        /*!< Current working offset in buffer */
  size_t tag_offset;    /*!< Tagged offset in buffer. Uses
                         *   SIZE_MAX if not set. */
};

/*! Set the data of a buffer.  With bounds safety, the pointer and the length
 *  can only be changed together.
 *
 *  \param[in] buf       Initialized buffer object
 *  \param[in] data      Start of the data
 *  \param[in] data_len  Length of the data */
static void
  ares_buf_set_data(ares_buf_t                                     *buf,
                    const unsigned char * ARES_COUNTED_BY(data_len) data,
                    size_t                                          data_len)
{
  buf->data     = data;
  buf->data_len = data_len;
}

ares_buf_t *ares_buf_create(void)
{
  ares_buf_t *buf = ares_malloc_zero(sizeof(*buf));
  if (buf == NULL) {
    return NULL;
  }

  buf->tag_offset = SIZE_MAX;
  return buf;
}

ares_buf_t *
  ares_buf_create_const(const unsigned char * ARES_COUNTED_BY(data_len) data,
                        size_t data_len)
{
  ares_buf_t *buf;

  if (data == NULL || data_len == 0) {
    return NULL;
  }

  buf = ares_buf_create();
  if (buf == NULL) {
    return NULL;
  }

  ares_buf_set_data(buf, data, data_len);

  return buf;
}

void ares_buf_destroy(ares_buf_t *buf)
{
  if (buf == NULL) {
    return;
  }
  ares_free(buf->alloc_buf);
  ares_free(buf);
}

static ares_bool_t ares_buf_is_const(const ares_buf_t *buf)
{
  if (buf == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (buf->data != NULL && buf->alloc_buf == NULL) {
    return ARES_TRUE;
  }

  return ARES_FALSE;
}

void ares_buf_reclaim(ares_buf_t *buf)
{
  size_t prefix_size;
  size_t data_size;

  if (buf == NULL) {
    return;
  }

  if (ares_buf_is_const(buf)) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Silence coverity.  All lengths are zero so would bail out later but
   * coverity doesn't know this */
  if (buf->alloc_buf == NULL) {
    return;
  }

  if (buf->tag_offset != SIZE_MAX && buf->tag_offset < buf->offset) {
    prefix_size = buf->tag_offset;
  } else {
    prefix_size = buf->offset;
  }

  if (prefix_size == 0) {
    return;
  }

  data_size = buf->data_len - prefix_size;

  memmove(buf->alloc_buf, buf->alloc_buf + prefix_size, data_size);
  ares_buf_set_data(buf, buf->alloc_buf, data_size);
  buf->offset -= prefix_size;
  if (buf->tag_offset != SIZE_MAX) {
    buf->tag_offset -= prefix_size;
  }
}

static ares_status_t ares_buf_ensure_space(ares_buf_t *buf, size_t needed_size)
{
  size_t         remaining_size;
  size_t         alloc_size;
  size_t         total_required;
  unsigned char *ptr;

  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  if (ares_buf_is_const(buf)) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* When calling ares_buf_finish_str() we end up adding a null terminator,
   * so we want to ensure the size is always sufficient for this as we don't
   * want an ARES_ENOMEM at that point.  needed_size == SIZE_MAX is rejected
   * because the increment below would wrap it to zero, which always fits.
   */
  if (needed_size == SIZE_MAX || buf->data_len >= SIZE_MAX - 1) {
    return ARES_ENOMEM;
  }

  needed_size++;

  if (needed_size > SIZE_MAX - buf->data_len) {
    return ARES_ENOMEM;
  }

  total_required = buf->data_len + needed_size;

  /* No need to do an expensive move operation, we have enough to just append */
  remaining_size = buf->alloc_buf_len - buf->data_len;
  if (remaining_size >= needed_size) {
    return ARES_SUCCESS;
  }

  /* See if just moving consumed data frees up enough space */
  ares_buf_reclaim(buf);

  remaining_size = buf->alloc_buf_len - buf->data_len;
  if (remaining_size >= needed_size) {
    return ARES_SUCCESS;
  }

  alloc_size = buf->alloc_buf_len;

  /* Not yet started */
  if (alloc_size == 0) {
    alloc_size = 16; /* Always shifts 1, so ends up being 32 minimum */
  }

  /* Increase allocation by powers of 2 */
  do {
    if (alloc_size > SIZE_MAX >> 1) {
      return ARES_ENOMEM;
    }
    alloc_size <<= 1;
  } while (alloc_size < total_required);

  ptr = ares_realloc(buf->alloc_buf, alloc_size);
  if (ptr == NULL) {
    return ARES_ENOMEM;
  }

  buf->alloc_buf     = ptr;
  buf->alloc_buf_len = alloc_size;
  ares_buf_set_data(buf, buf->alloc_buf, buf->data_len);

  return ARES_SUCCESS;
}

ares_status_t ares_buf_truncate(ares_buf_t *buf, size_t len)
{
  if (buf == NULL || ares_buf_is_const(buf) || len > ares_buf_len(buf)) {
    return ARES_EFORMERR;
  }

  ares_buf_set_data(buf, buf->alloc_buf, len + buf->offset);
  return ARES_SUCCESS;
}

ares_status_t
  ares_buf_append(ares_buf_t                                     *buf,
                  const unsigned char * ARES_COUNTED_BY(data_len) data,
                  size_t                                          data_len)
{
  ares_status_t status;

  if (data == NULL && data_len != 0) {
    return ARES_EFORMERR;
  }

  if (data_len == 0) {
    return ARES_SUCCESS;
  }

  status = ares_buf_ensure_space(buf, data_len);
  if (status != ARES_SUCCESS) {
    return status;
  }

  memcpy(buf->alloc_buf + buf->data_len, data, data_len);
  ares_buf_set_data(buf, buf->alloc_buf, buf->data_len + data_len);
  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_byte(ares_buf_t *buf, unsigned char b)
{
  return ares_buf_append(buf, &b, 1);
}

ares_status_t ares_buf_append_be16(ares_buf_t *buf, unsigned short u16)
{
  ares_status_t status;

  status = ares_buf_append_byte(buf, (unsigned char)((u16 >> 8) & 0xff));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_byte(buf, (unsigned char)(u16 & 0xff));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ARES_SUCCESS;
}

ares_status_t ares_buf_backfill_be16_length(ares_buf_t *buf, size_t pos)
{
  size_t len = ares_buf_len(buf);

  /* Check against the current data, including both bytes of the prefix,
   * before doing any offset arithmetic. */
  if (buf == NULL || ares_buf_is_const(buf) || len < 2 || pos > len - 2) {
    return ARES_EFORMERR;
  }

  len -= pos + 2;
  if (len > 65535) {
    return ARES_EBADQUERY;
  }

  buf->alloc_buf[buf->offset + pos]     = (unsigned char)((len >> 8) & 0xff);
  buf->alloc_buf[buf->offset + pos + 1] = (unsigned char)(len & 0xff);
  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_be32(ares_buf_t *buf, unsigned int u32)
{
  ares_status_t status;

  status = ares_buf_append_byte(buf, ((unsigned char)(u32 >> 24) & 0xff));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_byte(buf, ((unsigned char)(u32 >> 16) & 0xff));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_byte(buf, ((unsigned char)(u32 >> 8) & 0xff));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_byte(buf, ((unsigned char)u32 & 0xff));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_codepoint(ares_buf_t *buf, unsigned int codepoint)
{
  ares_status_t status;

  /* UTF-16 surrogate halves are not valid Unicode scalar values.  Same
   * error code as the fetch/decode direction uses for invalid scalars */
  if (codepoint >= 0xD800 && codepoint <= 0xDFFF) {
    return ARES_EBADSTR;
  }

  if (codepoint <= 0x7F) { /* 1 byte sequence */
    return ares_buf_append_byte(buf, (unsigned char)codepoint);
  }

  if (codepoint <= 0x7FF) { /* 2 byte sequence */
    status = ares_buf_append_byte(
      buf, (unsigned char)(0xC0 | ((codepoint >> 6) & 0x1F)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    return ares_buf_append_byte(buf,
                                (unsigned char)(0x80 | (codepoint & 0x3F)));
  }

  if (codepoint <= 0xFFFF) { /* 3 byte sequence */
    status = ares_buf_append_byte(
      buf, (unsigned char)(0xE0 | ((codepoint >> 12) & 0x0F)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }


    status = ares_buf_append_byte(
      buf, (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }


    return ares_buf_append_byte(buf,
                                (unsigned char)(0x80 | (codepoint & 0x3F)));
  }

  if (codepoint <= 0x10FFFF) { /* 4 byte sequence */
    status = ares_buf_append_byte(
      buf, (unsigned char)(0xF0 | ((codepoint >> 18) & 0x07)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }


    status = ares_buf_append_byte(
      buf, (unsigned char)(0x80 | ((codepoint >> 12) & 0x3F)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }


    status = ares_buf_append_byte(
      buf, (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    return ares_buf_append_byte(buf,
                                (unsigned char)(0x80 | (codepoint & 0x3F)));
  }

  /* > U+10FFFF is not a valid Unicode scalar value */
  return ARES_EBADSTR;
}

unsigned char * ARES_COUNTED_BY(*len) ares_buf_append_start(ares_buf_t *buf,
                                                            size_t     *len)
{
  ares_status_t status;

  if (len == NULL || *len == 0) {
    return NULL;
  }

  status = ares_buf_ensure_space(buf, *len);
  if (status != ARES_SUCCESS) {
    return NULL;
  }

  /* -1 for possible null terminator for ares_buf_finish_str() */
  *len = buf->alloc_buf_len - buf->data_len - 1;
  return buf->alloc_buf + buf->data_len;
}

void ares_buf_append_finish(ares_buf_t *buf, size_t len)
{
  if (buf == NULL) {
    return;
  }

  ares_buf_set_data(buf, buf->alloc_buf, buf->data_len + len);
}

/*! Destroy the buffer and return its data, which is NUL-terminated.  The
 *  terminator is not part of the length.
 *
 *  \param[in]  buf  Initialized buffer object
 *  \param[out] len  Length of the data
 *  \return pointer to the data, or NULL on failure */
static unsigned char * ARES_INDEXABLE ares_buf_finish(ares_buf_t *buf,
                                                      size_t     *len)
{
  unsigned char *ptr = NULL;
  if (buf == NULL || len == NULL || ares_buf_is_const(buf)) {
    return NULL;
  }

  ares_buf_reclaim(buf);

  /* We don't want to return NULL except on failure, may be zero-length */
  if (buf->alloc_buf == NULL && ares_buf_ensure_space(buf, 1) != ARES_SUCCESS) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  ptr  = buf->alloc_buf;
  *len = buf->data_len;
  ares_free(buf);

  /* NOTE: ensured via ares_buf_ensure_space() that there is always at least
   *       1 extra byte available for this specific use-case */
  ptr[*len] = 0;

  return ptr;
}

unsigned char * ARES_COUNTED_BY(*len) ares_buf_finish_bin(ares_buf_t *buf,
                                                          size_t     *len)
{
  unsigned char *ptr;
  size_t         mylen = 0;

  if (len == NULL) {
    return NULL;
  }

  ptr = ares_buf_finish(buf, &mylen);
  if (ptr == NULL) {
    return NULL;
  }

  *len = mylen;
  return ptr;
}

char * ARES_NUL_TERMINATED ares_buf_finish_str(ares_buf_t *buf, size_t *len)
{
  char  *ptr;
  size_t mylen;

  ptr = (char *)ares_buf_finish(buf, &mylen);
  if (ptr == NULL) {
    return NULL;
  }

  if (len != NULL) {
    *len = mylen;
  }

  return ARES_STR_FROM_BUF(ptr, ptr + mylen);
}

void ares_buf_tag(ares_buf_t *buf)
{
  if (buf == NULL) {
    return;
  }

  buf->tag_offset = buf->offset;
}

ares_status_t ares_buf_tag_rollback(ares_buf_t *buf)
{
  if (buf == NULL || buf->tag_offset == SIZE_MAX) {
    return ARES_EFORMERR;
  }

  buf->offset     = buf->tag_offset;
  buf->tag_offset = SIZE_MAX;
  return ARES_SUCCESS;
}

ares_status_t ares_buf_tag_clear(ares_buf_t *buf)
{
  if (buf == NULL || buf->tag_offset == SIZE_MAX) {
    return ARES_EFORMERR;
  }

  buf->tag_offset = SIZE_MAX;
  return ARES_SUCCESS;
}

const unsigned char * ARES_COUNTED_BY(*len)
ares_buf_tag_fetch(const ares_buf_t *buf, size_t *len)
{
  if (buf == NULL || buf->tag_offset == SIZE_MAX || len == NULL) {
    return NULL;
  }

  *len = buf->offset - buf->tag_offset;
  return buf->data + buf->tag_offset;
}

size_t ares_buf_tag_length(const ares_buf_t *buf)
{
  if (buf == NULL || buf->tag_offset == SIZE_MAX) {
    return 0;
  }
  return buf->offset - buf->tag_offset;
}

ares_status_t
  ares_buf_tag_fetch_bytes(const ares_buf_t                     *buf,
                           unsigned char * ARES_COUNTED_BY(*len) bytes,
                           size_t                               *len)
{
  size_t               ptr_len = 0;
  const unsigned char *ptr     = ares_buf_tag_fetch(buf, &ptr_len);

  if (ptr == NULL || bytes == NULL || len == NULL) {
    return ARES_EFORMERR;
  }

  if (*len < ptr_len) {
    return ARES_EFORMERR;
  }

  *len = ptr_len;

  if (ptr_len > 0) {
    memcpy(bytes, ptr, ptr_len);
  }
  return ARES_SUCCESS;
}

ares_status_t ares_buf_tag_fetch_constbuf(const ares_buf_t *buf,
                                          ares_buf_t      **newbuf)
{
  size_t               ptr_len = 0;
  const unsigned char *ptr     = ares_buf_tag_fetch(buf, &ptr_len);

  if (ptr == NULL || newbuf == NULL) {
    return ARES_EFORMERR;
  }

  *newbuf = ares_buf_create_const(ptr, ptr_len);
  if (*newbuf == NULL) {
    return ARES_ENOMEM;
  }
  return ARES_SUCCESS;
}

ares_status_t ares_buf_tag_fetch_into_buf(const ares_buf_t *buf,
                                          ares_buf_t       *dest)
{
  size_t               ptr_len = 0;
  const unsigned char *ptr     = NULL;

  /* Appending to the source could reallocate the data being copied */
  if (buf == NULL || dest == NULL || buf == dest ||
      buf->tag_offset == SIZE_MAX) {
    return ARES_EFORMERR;
  }

  /* Empty range: nothing to append.  Checked before ares_buf_tag_fetch() as a
   * buffer that has never held data has no data pointer to offset. */
  if (ares_buf_tag_length(buf) == 0) {
    return ARES_SUCCESS;
  }

  ptr = ares_buf_tag_fetch(buf, &ptr_len);
  if (ptr == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return ares_buf_append(dest, ptr, ptr_len);
}

static ares_status_t
  ares_buf_validate_charset(const unsigned char * ARES_COUNTED_BY(len) ptr,
                            size_t len, ares_buf_charset_t charset);

ares_status_t ares_buf_tag_fetch_string(const ares_buf_t           *buf,
                                        char * ARES_COUNTED_BY(len) str,
                                        size_t len, ares_buf_charset_t charset)
{
  size_t        out_len;
  ares_status_t status;

  if (str == NULL || len == 0) {
    return ARES_EFORMERR;
  }

  /* Space for NULL terminator */
  out_len = len - 1;

  status = ares_buf_tag_fetch_bytes(buf, (unsigned char *)str, &out_len);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* NULL terminate */
  str[out_len] = 0;

  return ares_buf_validate_charset((const unsigned char *)str, out_len,
                                   charset);
}

ares_status_t ares_buf_tag_fetch_strdup(const ares_buf_t           *buf,
                                        char * ARES_NUL_TERMINATED *str,
                                        ares_buf_charset_t          charset)
{
  size_t               ptr_len  = 0;
  size_t               alloclen = 0;
  const unsigned char *ptr      = ares_buf_tag_fetch(buf, &ptr_len);
  char                *out;
  ares_status_t        status;

  if (ptr == NULL || str == NULL) {
    return ARES_EFORMERR;
  }

  /* Room for the NUL.  Check before charset validation, which walks ptr_len
   * bytes, and before the allocation, which would wrap to zero. */
  if (ares_size_t_add_overflow(ptr_len, 1, &alloclen)) {
    return ARES_ENOMEM;
  }

  status = ares_buf_validate_charset(ptr, ptr_len, charset);
  if (status != ARES_SUCCESS) {
    return status;
  }

  out = ares_malloc(alloclen);
  if (out == NULL) {
    *str = NULL;
    return ARES_ENOMEM;
  }

  if (ptr_len > 0) {
    memcpy(out, ptr, ptr_len);
  }
  out[ptr_len] = 0;
  *str         = ARES_STR_FROM_BUF(out, out + ptr_len);
  return ARES_SUCCESS;
}

static const unsigned char * ARES_COUNTED_BY(*len)
ares_buf_fetch(const ares_buf_t *buf, size_t *len)
{
  if (len != NULL) {
    *len = 0;
  }

  if (buf == NULL || len == NULL || buf->data == NULL) {
    return NULL;
  }

  *len = buf->data_len - buf->offset;
  if (*len == 0) {
    return NULL;
  }

  return buf->data + buf->offset;
}

ares_bool_t ares_buf_isprint(const ares_buf_t *buf)
{
  size_t               len;
  const unsigned char *data = ares_buf_fetch(buf, &len);

  if (data == NULL || len == 0) {
    return ARES_FALSE;
  }

  return ares_str_isprint((const char *)data, len);
}

ares_status_t ares_buf_consume(ares_buf_t *buf, size_t len)
{
  size_t remaining_len;

  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  remaining_len = ares_buf_len(buf);
  if (remaining_len < len) {
    return ARES_EBADRESP;
  }

  buf->offset += len;
  return ARES_SUCCESS;
}

ares_status_t ares_buf_fetch_be16(ares_buf_t *buf, unsigned short *u16)
{
  size_t               remaining_len;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);
  unsigned int         u32;

  if (buf == NULL || u16 == NULL || remaining_len < sizeof(*u16)) {
    return ARES_EBADRESP;
  }

  /* Do math in an unsigned int in order to prevent warnings due to automatic
   * conversion by the compiler from short to int during shifts */
  u32  = ((unsigned int)(ptr[0]) << 8 | (unsigned int)ptr[1]);
  *u16 = (unsigned short)(u32 & 0xFFFF);

  return ares_buf_consume(buf, sizeof(*u16));
}

ares_status_t ares_buf_fetch_be32(ares_buf_t *buf, unsigned int *u32)
{
  size_t               remaining_len;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);

  if (buf == NULL || u32 == NULL || remaining_len < sizeof(*u32)) {
    return ARES_EBADRESP;
  }

  *u32 = ((unsigned int)(ptr[0]) << 24 | (unsigned int)(ptr[1]) << 16 |
          (unsigned int)(ptr[2]) << 8 | (unsigned int)(ptr[3]));

  return ares_buf_consume(buf, sizeof(*u32));
}

/*! Decode and validate a single UTF-8 sequence.  Rejects truncated and
 *  malformed sequences, overlong encodings, UTF-16 surrogate halves, and
 *  codepoints beyond U+10FFFF so no invalid Unicode scalar value is ever
 *  emitted. */
static ares_status_t
  ares_utf8_decode_cp(const unsigned char * ARES_COUNTED_BY(remaining_len) ptr,
                      size_t remaining_len, unsigned int *codepoint,
                      size_t *len_used)
{
  unsigned int cp;

  if (ptr == NULL || remaining_len < 1) {
    return ARES_EBADRESP;
  }

  if ((ptr[0] & 0x80) == 0) { /* 1-byte sequence (ASCII) */
    cp        = ptr[0];
    *len_used = 1;
  } else if ((ptr[0] & 0xE0) == 0xC0) { /* 2-byte sequence */
    if (remaining_len < 2 || (ptr[1] & 0xC0) != 0x80) {
      return ARES_EBADSTR;
    }
    cp = (unsigned int)(((unsigned int)(ptr[0] & 0x1F) << 6) |
                        (unsigned int)(ptr[1] & 0x3F));
    /* Overlong encoding */
    if (cp < 0x80) {
      return ARES_EBADSTR;
    }
    *len_used = 2;
  } else if ((ptr[0] & 0xF0) == 0xE0) { /* 3-byte sequence */
    if (remaining_len < 3 || (ptr[1] & 0xC0) != 0x80 ||
        (ptr[2] & 0xC0) != 0x80) {
      return ARES_EBADSTR;
    }
    cp = (unsigned int)(((unsigned int)(ptr[0] & 0x0F) << 12) |
                        ((unsigned int)(ptr[1] & 0x3F) << 6) |
                        (unsigned int)(ptr[2] & 0x3F));
    /* Overlong encoding or UTF-16 surrogate half */
    if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) {
      return ARES_EBADSTR;
    }
    *len_used = 3;
  } else if ((ptr[0] & 0xF8) == 0xF0) { /* 4-byte sequence */
    if (remaining_len < 4 || (ptr[1] & 0xC0) != 0x80 ||
        (ptr[2] & 0xC0) != 0x80 || (ptr[3] & 0xC0) != 0x80) {
      return ARES_EBADSTR;
    }
    cp = (unsigned int)(((unsigned int)(ptr[0] & 0x07) << 18) |
                        ((unsigned int)(ptr[1] & 0x3F) << 12) |
                        ((unsigned int)(ptr[2] & 0x3F) << 6) |
                        (unsigned int)(ptr[3] & 0x3F));
    /* Overlong encoding or beyond last valid codepoint */
    if (cp < 0x10000 || cp > 0x10FFFF) {
      return ARES_EBADSTR;
    }
    *len_used = 4;
  } else {
    return ARES_EBADSTR;
  }

  *codepoint = cp;
  return ARES_SUCCESS;
}

ares_status_t ares_buf_fetch_codepoint(ares_buf_t *buf, unsigned int *codepoint)
{
  size_t               remaining_len;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);
  size_t               len_used;
  ares_status_t        status;

  if (buf == NULL || codepoint == NULL) {
    return ARES_EBADRESP;
  }

  status = ares_utf8_decode_cp(ptr, remaining_len, codepoint, &len_used);
  if (status != ARES_SUCCESS) {
    return status;
  }

  return ares_buf_consume(buf, len_used);
}

ares_status_t ares_buf_fetch_bytes(ares_buf_t                          *buf,
                                   unsigned char * ARES_COUNTED_BY(len) bytes,
                                   size_t                               len)
{
  size_t               remaining_len;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);

  if (buf == NULL || bytes == NULL || len == 0 || remaining_len < len) {
    return ARES_EBADRESP;
  }

  memcpy(bytes, ptr, len);
  return ares_buf_consume(buf, len);
}

ares_status_t ares_buf_fetch_bytes_dup(ares_buf_t *buf, size_t len,
                                       ares_bool_t     null_term,
                                       unsigned char **bytes)
{
  size_t               remaining_len;
  size_t               alloclen;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);
  unsigned char       *out;

  /* Zero bytes is only meaningful when NUL terminating, since the result is
   * then an empty string rather than a zero-byte allocation. */
  if (buf == NULL || bytes == NULL || (len == 0 && !null_term) ||
      remaining_len < len) {
    return ARES_EBADRESP;
  }

  /* A terminating NUL needs one extra byte.  len itself is a legal
   * allocation size; only the increment can wrap. */
  alloclen = len;
  if (null_term && ares_size_t_add_overflow(len, 1, &alloclen)) {
    return ARES_ENOMEM;
  }

  out    = ares_malloc(alloclen);
  *bytes = out;
  if (out == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (len > 0) {
    memcpy(out, ptr, len);
  }
  if (null_term) {
    out[len] = 0;
  }
  return ares_buf_consume(buf, len);
}

/*! Validate data is printable ASCII or valid UTF-8 sequences */
static ares_status_t
  ares_buf_validate_print_utf8(const unsigned char * ARES_COUNTED_BY(len) ptr,
                               size_t                                     len)
{
  size_t i;

  for (i = 0; i < len;) {
    unsigned int  cp;
    size_t        len_used;
    ares_status_t status;

    status = ares_utf8_decode_cp(ptr + i, len - i, &cp, &len_used);
    if (status != ARES_SUCCESS) {
      return status;
    }
    if (cp < 0x80 && !ares_isprint((unsigned char)cp)) {
      return ARES_EBADSTR;
    }
    i += len_used;
  }

  return ARES_SUCCESS;
}

static ares_status_t
  ares_buf_validate_charset(const unsigned char * ARES_COUNTED_BY(len) ptr,
                            size_t len, ares_buf_charset_t charset)
{
  switch (charset) {
    case ARES_BUF_CHARSET_ASCII:
      if (!ares_str_isprint((const char *)ptr, len)) {
        return ARES_EBADSTR;
      }
      return ARES_SUCCESS;
    case ARES_BUF_CHARSET_UTF8:
      return ares_buf_validate_print_utf8(ptr, len);
  }

  return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
}

ares_status_t ares_buf_fetch_str_dup(ares_buf_t *buf, size_t len,
                                     char * ARES_NUL_TERMINATED *str,
                                     ares_buf_charset_t          charset)
{
  size_t               remaining_len;
  size_t               alloclen;
  ares_status_t        status;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);
  char                *out;

  if (buf == NULL || str == NULL || len == 0 || remaining_len < len) {
    return ARES_EBADRESP;
  }

  /* Room for the NUL.  Check before charset validation, which walks len
   * bytes, and before the allocation, which would wrap to zero. */
  if (ares_size_t_add_overflow(len, 1, &alloclen)) {
    return ARES_ENOMEM;
  }

  status = ares_buf_validate_charset(ptr, len, charset);
  if (status != ARES_SUCCESS) {
    return status;
  }

  out = ares_malloc(alloclen);
  if (out == NULL) {
    *str = NULL;        /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  memcpy(out, ptr, len);
  out[len] = 0;
  *str     = ARES_STR_FROM_BUF(out, out + len);

  return ares_buf_consume(buf, len);
}

ares_status_t ares_buf_fetch_bytes_into_buf(ares_buf_t *buf, ares_buf_t *dest,
                                            size_t len)
{
  size_t               remaining_len;
  const unsigned char *ptr = ares_buf_fetch(buf, &remaining_len);
  ares_status_t        status;

  if (buf == NULL || dest == NULL || len == 0 || remaining_len < len) {
    return ARES_EBADRESP;
  }

  status = ares_buf_append(dest, ptr, len);
  if (status != ARES_SUCCESS) {
    return status;
  }

  return ares_buf_consume(buf, len);
}

static ares_bool_t ares_is_whitespace(unsigned char c,
                                      ares_bool_t   include_linefeed)
{
  switch (c) {
    case '\r':
    case '\t':
    case ' ':
    case '\v':
    case '\f':
      return ARES_TRUE;
    case '\n':
      return include_linefeed;
    default:
      break;
  }
  return ARES_FALSE;
}

size_t ares_buf_consume_whitespace(ares_buf_t *buf,
                                   ares_bool_t include_linefeed)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  size_t               i;

  if (ptr == NULL) {
    return 0;
  }

  for (i = 0; i < remaining_len; i++) {
    if (!ares_is_whitespace(ptr[i], include_linefeed)) {
      break;
    }
  }

  if (i > 0) {
    ares_buf_consume(buf, i);
  }
  return i;
}

size_t ares_buf_consume_nonwhitespace(ares_buf_t *buf)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  size_t               i;

  if (ptr == NULL) {
    return 0;
  }

  for (i = 0; i < remaining_len; i++) {
    if (ares_is_whitespace(ptr[i], ARES_TRUE)) {
      break;
    }
  }

  if (i > 0) {
    ares_buf_consume(buf, i);
  }
  return i;
}

size_t ares_buf_consume_line(ares_buf_t *buf, ares_bool_t include_linefeed)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  size_t               i;

  if (ptr == NULL) {
    return 0;
  }

  for (i = 0; i < remaining_len; i++) {
    if (ptr[i] == '\n') {
      goto done;
    }
  }

done:
  if (include_linefeed && i < remaining_len && ptr[i] == '\n') {
    i++;
  }

  if (i > 0) {
    ares_buf_consume(buf, i);
  }
  return i;
}

size_t ares_buf_consume_until_charset(
  ares_buf_t *buf, const unsigned char * ARES_COUNTED_BY(len) charset,
  size_t len, ares_bool_t require_charset)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  size_t               pos;
  ares_bool_t          found = ARES_FALSE;

  if (ptr == NULL || charset == NULL || len == 0) {
    return require_charset ? SIZE_MAX : 0;
  }

  /* Optimize for single character searches */
  if (len == 1) {
    const unsigned char *p = ares_memmem(ptr, remaining_len, charset, 1);
    if (p != NULL) {
      found = ARES_TRUE;
      pos   = (size_t)(p - ptr);
    } else {
      pos = remaining_len;
    }
    goto done;
  }

  for (pos = 0; pos < remaining_len; pos++) {
    size_t j;
    for (j = 0; j < len; j++) {
      if (ptr[pos] == charset[j]) {
        found = ARES_TRUE;
        goto done;
      }
    }
  }

done:
  if (require_charset && !found) {
    return SIZE_MAX;
  }

  if (pos > 0) {
    ares_buf_consume(buf, pos);
  }
  return pos;
}

size_t ares_buf_consume_last_charset(
  ares_buf_t *buf, const unsigned char * ARES_COUNTED_BY(len) charset,
  size_t len, ares_bool_t require_charset)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  ares_ssize_t         pos;
  ares_bool_t          found = ARES_FALSE;

  if (ptr == NULL || charset == NULL || len == 0) {
    return require_charset ? SIZE_MAX : 0;
  }

  for (pos = (ares_ssize_t)remaining_len - 1; pos >= 0; pos--) {
    size_t j;
    for (j = 0; j < len; j++) {
      if (ptr[pos] == charset[j]) {
        found = ARES_TRUE;
        goto done;
      }
    }
  }

done:
  if (!found) {
    if (require_charset) {
      return SIZE_MAX;
    }
    ares_buf_consume(buf, remaining_len);
    return remaining_len;
  }

  if (pos > 0) {
    ares_buf_consume(buf, (size_t)pos);
  }
  return (size_t)pos;
}

size_t
  ares_buf_consume_until_seq(ares_buf_t                                *buf,
                             const unsigned char * ARES_COUNTED_BY(len) seq,
                             size_t len, ares_bool_t require_seq)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  const unsigned char *p;
  size_t               consume_len = 0;

  if (ptr == NULL || seq == NULL || len == 0) {
    return require_seq ? SIZE_MAX : 0;
  }

  p = ares_memmem(ptr, remaining_len, seq, len);
  if (require_seq && p == NULL) {
    return SIZE_MAX;
  }

  if (p != NULL) {
    consume_len = (size_t)(p - ptr);
  } else {
    consume_len = remaining_len;
  }

  if (consume_len > 0) {
    ares_buf_consume(buf, consume_len);
  }

  return consume_len;
}

size_t
  ares_buf_consume_charset(ares_buf_t                                *buf,
                           const unsigned char * ARES_COUNTED_BY(len) charset,
                           size_t                                     len)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  size_t               i;

  if (ptr == NULL || charset == NULL || len == 0) {
    return 0;
  }

  for (i = 0; i < remaining_len; i++) {
    size_t j;
    for (j = 0; j < len; j++) {
      if (ptr[i] == charset[j]) {
        break;
      }
    }
    /* Not found */
    if (j == len) {
      break;
    }
  }

  if (i > 0) {
    ares_buf_consume(buf, i);
  }
  return i;
}

static void ares_buf_destroy_cb(void *arg)
{
  ares_buf_t ** ARES_SINGLE buf = arg;
  ares_buf_destroy(*buf);
}

static ares_bool_t
  ares_buf_split_isduplicate(ares_array_t                              *arr,
                             const unsigned char * ARES_COUNTED_BY(len) val,
                             size_t len, ares_buf_split_t flags)
{
  size_t i;
  size_t num = ares_array_len(arr);

  for (i = 0; i < num; i++) {
    ares_buf_t ** ARES_SINGLE bufptr = ares_array_at(arr, i);
    const ares_buf_t         *buf    = *bufptr;
    size_t                    plen   = 0;
    const unsigned char      *ptr    = ares_buf_peek(buf, &plen);

    /* Can't be duplicate if lengths mismatch */
    if (plen != len) {
      continue;
    }

    if (flags & ARES_BUF_SPLIT_CASE_INSENSITIVE) {
      if (ares_memeq_ci(ptr, val, len)) {
        return ARES_TRUE;
      }
    } else {
      if (ares_memeq(ptr, val, len)) {
        return ARES_TRUE;
      }
    }
  }

  return ARES_FALSE;
}

ares_status_t
  ares_buf_split(ares_buf_t                                       *buf,
                 const unsigned char * ARES_COUNTED_BY(delims_len) delims,
                 size_t delims_len, ares_buf_split_t flags, size_t max_sections,
                 ares_array_t **arr)
{
  ares_status_t status = ARES_SUCCESS;
  ares_bool_t   first  = ARES_TRUE;

  if (buf == NULL || delims == NULL || delims_len == 0 || arr == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *arr = ares_array_create(sizeof(ares_buf_t *), ares_buf_destroy_cb);
  if (*arr == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  while (ares_buf_len(buf)) {
    size_t               len = 0;
    const unsigned char *ptr;

    if (first) {
      /* No delimiter yet, just tag the start */
      ares_buf_tag(buf);
    } else {
      if (flags & ARES_BUF_SPLIT_KEEP_DELIMS) {
        /* tag then eat delimiter so its first byte in buffer */
        ares_buf_tag(buf);
        ares_buf_consume(buf, 1);
      } else {
        /* throw away delimiter */
        ares_buf_consume(buf, 1);
        ares_buf_tag(buf);
      }
    }

    if (max_sections && ares_array_len(*arr) >= max_sections - 1) {
      ares_buf_consume(buf, ares_buf_len(buf));
    } else {
      ares_buf_consume_until_charset(buf, delims, delims_len, ARES_FALSE);
    }

    ptr = ares_buf_tag_fetch(buf, &len);

    /* Shouldn't be possible */
    if (ptr == NULL) {
      status = ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
      goto done;
    }

    if (flags & ARES_BUF_SPLIT_LTRIM) {
      size_t i;
      for (i = 0; i < len; i++) {
        if (!ares_is_whitespace(ptr[i], ARES_TRUE)) {
          break;
        }
      }
      ptr += i;
      len -= i;
    }

    if (flags & ARES_BUF_SPLIT_RTRIM) {
      while (len > 0 && ares_is_whitespace(ptr[len - 1], ARES_TRUE)) {
        len--;
      }
    }

    if (len != 0 || flags & ARES_BUF_SPLIT_ALLOW_BLANK) {
      ares_buf_t *data;

      if (!(flags & ARES_BUF_SPLIT_NO_DUPLICATES) ||
          !ares_buf_split_isduplicate(*arr, ptr, len, flags)) {
        /* Since we don't allow const buffers of 0 length, and user wants
         * 0-length buffers, swap what we do here */
        if (len) {
          data = ares_buf_create_const(ptr, len);
        } else {
          data = ares_buf_create();
        }

        if (data == NULL) {
          status = ARES_ENOMEM;
          goto done;
        }

        status = ares_array_insertdata_last(*arr, &data);
        if (status != ARES_SUCCESS) {
          ares_buf_destroy(data);
          goto done;
        }
      }
    }

    first = ARES_FALSE;
  }

done:
  if (status != ARES_SUCCESS) {
    ares_array_destroy(*arr);
    *arr = NULL;
  }

  return status;
}

ares_status_t ares_buf_split_str_array(
  ares_buf_t *buf, const unsigned char * ARES_COUNTED_BY(delims_len) delims,
  size_t delims_len, ares_buf_split_t flags, size_t max_sections,
  ares_array_t **arr)
{
  ares_status_t              status;
  ares_array_t * ARES_SINGLE split = NULL;
  size_t                     i;
  size_t                     len;

  if (arr == NULL) {
    return ARES_EFORMERR;
  }

  *arr = NULL;

  status = ares_buf_split(buf, delims, delims_len, flags, max_sections, &split);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  *arr = ares_array_create(sizeof(char *), ares_free_str_member);
  if (*arr == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  len = ares_array_len(split);
  for (i = 0; i < len; i++) {
    ares_buf_t ** ARES_SINGLE  bufptr = ares_array_at(split, i);
    ares_buf_t                *lbuf   = *bufptr;
    char * ARES_NUL_TERMINATED str    = NULL;

    status = ares_buf_fetch_str_dup(lbuf, ares_buf_len(lbuf), &str,
                                    (flags & ARES_BUF_SPLIT_UTF8)
                                      ? ARES_BUF_CHARSET_UTF8
                                      : ARES_BUF_CHARSET_ASCII);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    status = ares_array_insertdata_last(*arr, &str);
    if (status != ARES_SUCCESS) {
      ares_free(ARES_STR_BOUNDS(str));
      goto done;
    }
  }

done:
  ares_array_destroy(split);
  if (status != ARES_SUCCESS) {
    ares_array_destroy(*arr);
    *arr = NULL;
  }
  return status;
}

ares_status_t
  ares_buf_split_str(ares_buf_t                                       *buf,
                     const unsigned char * ARES_COUNTED_BY(delims_len) delims,
                     size_t delims_len, ares_buf_split_t flags,
                     size_t max_sections, char ***strs, size_t *nstrs)
{
  ares_status_t              status;
  ares_array_t * ARES_SINGLE arr = NULL;

  if (strs == NULL || nstrs == NULL) {
    return ARES_EFORMERR;
  }

  *strs  = NULL;
  *nstrs = 0;

  status = ares_buf_split_str_array(buf, delims, delims_len, flags,
                                    max_sections, &arr);

  if (status != ARES_SUCCESS) {
    goto done;
  }

done:
  if (status == ARES_SUCCESS) {
    *strs = ares_array_finish(arr, nstrs);
  } else {
    ares_array_destroy(arr);
  }
  return status;
}

ares_bool_t
  ares_buf_begins_with(const ares_buf_t                               *buf,
                       const unsigned char * ARES_COUNTED_BY(data_len) data,
                       size_t                                          data_len)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);

  if (ptr == NULL || data == NULL || data_len == 0) {
    return ARES_FALSE;
  }

  if (data_len > remaining_len) {
    return ARES_FALSE;
  }

  if (memcmp(ptr, data, data_len) != 0) {
    return ARES_FALSE;
  }

  return ARES_TRUE;
}

ares_bool_t
  ares_buf_begins_with_ci(const ares_buf_t                               *buf,
                          const unsigned char * ARES_COUNTED_BY(data_len) data,
                          size_t data_len)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);

  if (ptr == NULL || data == NULL || data_len == 0) {
    return ARES_FALSE;
  }

  if (data_len > remaining_len) {
    return ARES_FALSE;
  }

  return ares_memeq_ci(ptr, data, data_len);
}

static ares_bool_t ares_buf_peek_equal_int(const ares_buf_t *buf,
                                           const ares_buf_t *other,
                                           ares_bool_t       ignore_case)
{
  size_t               len       = 0;
  size_t               other_len = 0;
  const unsigned char *ptr       = ares_buf_fetch(buf, &len);
  const unsigned char *other_ptr = ares_buf_fetch(other, &other_len);

  if (buf == NULL || other == NULL) {
    return ARES_FALSE;
  }

  if (len != other_len) {
    return ARES_FALSE;
  }

  /* Both empty */
  if (len == 0) {
    return ARES_TRUE;
  }

  if (ignore_case) {
    return ares_memeq_ci(ptr, other_ptr, len);
  }
  return ares_memeq(ptr, other_ptr, len);
}

ares_bool_t ares_buf_peek_equal(const ares_buf_t *buf, const ares_buf_t *other)
{
  return ares_buf_peek_equal_int(buf, other, ARES_FALSE);
}

ares_bool_t ares_buf_peek_equal_ci(const ares_buf_t *buf,
                                   const ares_buf_t *other)
{
  return ares_buf_peek_equal_int(buf, other, ARES_TRUE);
}

size_t ares_buf_len(const ares_buf_t *buf)
{
  if (buf == NULL) {
    return 0;
  }

  return buf->data_len - buf->offset;
}

ares_status_t ares_buf_len_utf8(const ares_buf_t *buf, size_t *len)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);
  size_t               offset;
  size_t               cnt      = 0;
  size_t               len_used = 0;

  if (buf == NULL || len == NULL) {
    return ARES_EFORMERR;
  }

  for (offset = 0; offset < remaining_len; offset += len_used) {
    unsigned int  cp;
    ares_status_t status;

    status =
      ares_utf8_decode_cp(ptr + offset, remaining_len - offset, &cp, &len_used);
    if (status != ARES_SUCCESS) {
      return status;
    }
    cnt++;
  }

  *len = cnt;
  return ARES_SUCCESS;
}

const unsigned char * ARES_COUNTED_BY(*len) ares_buf_peek(const ares_buf_t *buf,
                                                          size_t           *len)
{
  return ares_buf_fetch(buf, len);
}

ares_status_t ares_buf_replace(
  ares_buf_t *buf, const unsigned char * ARES_COUNTED_BY(srch_size) srch,
  size_t srch_size, const unsigned char * ARES_COUNTED_BY(rplc_size) rplc,
  size_t rplc_size)
{
  size_t        processed_len = 0;
  ares_status_t status;

  if (buf == NULL || buf->alloc_buf == NULL || srch == NULL || srch_size == 0 ||
      (rplc == NULL && rplc_size != 0)) {
    return ARES_EFORMERR;
  }

  while (1) {
    unsigned char *ptr           = buf->alloc_buf + buf->offset + processed_len;
    size_t         remaining_len = buf->data_len - buf->offset - processed_len;
    size_t         found_offset  = 0;
    size_t         move_data_len;

    /* Find pattern */
    ptr = ares_memmem(ptr, remaining_len, srch, srch_size);
    if (ptr == NULL) {
      break;
    }

    /* Store the offset this was found because our actual pointer might be
     * switched out from under us by the call to ensure_space() if the
     * replacement pattern is larger than the search pattern */
    found_offset = (size_t)(ptr - buf->alloc_buf) - buf->offset;
    if (rplc_size > srch_size) {
      status = ares_buf_ensure_space(buf, rplc_size - srch_size);
      if (status != ARES_SUCCESS) {
        return status;
      }
    }

    /* Impossible, but silence clang */
    if (buf->alloc_buf == NULL) {
      return ARES_ENOMEM;
    }

    /* Recalculate actual pointer */
    ptr = buf->alloc_buf + buf->offset + found_offset;

    /* Move the data */
    move_data_len = buf->data_len - buf->offset - found_offset - srch_size;
    memmove(ptr + rplc_size, ptr + srch_size, move_data_len);

    /* Copy in the replacement data */
    if (rplc != NULL && rplc_size > 0) {
      memcpy(ptr, rplc, rplc_size);
    }

    ares_buf_set_data(buf, buf->alloc_buf,
                      buf->data_len - srch_size + rplc_size);

    processed_len = found_offset + rplc_size;
  }

  return ARES_SUCCESS;
}

ares_status_t ares_buf_peek_byte(const ares_buf_t *buf, unsigned char *b)
{
  size_t               remaining_len = 0;
  const unsigned char *ptr           = ares_buf_fetch(buf, &remaining_len);

  if (buf == NULL || b == NULL) {
    return ARES_EFORMERR;
  }

  if (remaining_len == 0) {
    return ARES_EBADRESP;
  }
  *b = ptr[0];
  return ARES_SUCCESS;
}

size_t ares_buf_get_position(const ares_buf_t *buf)
{
  if (buf == NULL) {
    return 0;
  }
  return buf->offset;
}

ares_status_t ares_buf_set_position(ares_buf_t *buf, size_t idx)
{
  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  if (idx > buf->data_len) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  buf->offset = idx;
  return ARES_SUCCESS;
}

/*! Parse a length-prefixed character string (RFC 1035, section 3.3).
 *
 *  \param[in]  buf                 Initialized buffer object
 *  \param[in]  remaining_len       Maximum length, including the prefix
 *  \param[out] out                 Buffer with the data, to be destroyed by the
 *                                  caller.  NULL to only skip the string.
 *  \param[in]  validate_printable  Only allow printable ASCII
 *  \return ARES_SUCCESS on success */
static ares_status_t
  ares_buf_parse_dns_binstr_int(ares_buf_t *buf, size_t remaining_len,
                                ares_buf_t **out,
                                ares_bool_t  validate_printable)
{
  unsigned char len;
  ares_status_t status = ARES_EBADRESP;
  ares_buf_t   *binbuf = NULL;

  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  if (remaining_len == 0) {
    return ARES_EBADRESP;
  }

  binbuf = ares_buf_create();
  if (binbuf == NULL) {
    return ARES_ENOMEM;
  }

  status = ares_buf_fetch_bytes(buf, &len, 1);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  remaining_len--;

  if (len > remaining_len) {
    status = ARES_EBADRESP;
    goto done;
  }

  if (len) {
    /* When used by the _str() parser, it really needs to be validated to
     * be a valid printable ascii string.  Do that here */
    if (validate_printable && ares_buf_len(buf) >= len) {
      size_t               mylen;
      const unsigned char *data = ares_buf_peek(buf, &mylen);
      if (!ares_str_isprint((const char *)data, len)) {
        status = ARES_EBADSTR;
        goto done;
      }
    }

    if (out != NULL) {
      status = ares_buf_fetch_bytes_into_buf(buf, binbuf, len);
    } else {
      status = ares_buf_consume(buf, len);
    }
  }

done:
  if (status == ARES_SUCCESS && out != NULL) {
    *out = binbuf;
  } else {
    ares_buf_destroy(binbuf);
  }

  return status;
}

ares_status_t
  ares_buf_parse_dns_binstr(ares_buf_t *buf, size_t remaining_len,
                            unsigned char * ARES_COUNTED_BY(*bin_len) * bin,
                            size_t *bin_len)
{
  ares_buf_t * ARES_SINGLE binbuf = NULL;
  unsigned char           *result;
  size_t                   len = 0;
  ares_status_t            status;

  status = ares_buf_parse_dns_binstr_int(
    buf, remaining_len, bin != NULL ? &binbuf : NULL, ARES_FALSE);
  if (status != ARES_SUCCESS || bin == NULL) {
    return status;
  }

  /* NOTE: ares_buf_finish_bin() guarantees NULL termination */
  result = ares_buf_finish_bin(binbuf, &len);
  if (result == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_buf_destroy(binbuf);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }

  *bin     = result;
  *bin_len = len;
  return ARES_SUCCESS;
}

ares_status_t ares_buf_parse_dns_str(ares_buf_t *buf, size_t remaining_len,
                                     char * ARES_NUL_TERMINATED *str)
{
  ares_buf_t * ARES_SINGLE   binbuf = NULL;
  char * ARES_NUL_TERMINATED result;
  ares_status_t              status;

  status = ares_buf_parse_dns_binstr_int(
    buf, remaining_len, str != NULL ? &binbuf : NULL, ARES_TRUE);
  if (status != ARES_SUCCESS || str == NULL) {
    return status;
  }

  result = ares_buf_finish_str(binbuf, NULL);
  if (result == NULL) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_buf_destroy(binbuf);
    return ARES_ENOMEM;
    /* LCOV_EXCL_STOP */
  }

  *str = result;
  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_num_dec(ares_buf_t *buf, size_t num, size_t len)
{
  size_t        div     = 1;
  size_t        ndigits = 1;
  ares_status_t status;

  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  /* Find the largest power of 10 not above num.  Comparing against num / 10
   * rather than multiplying first means div can never overflow size_t. */
  while (div <= num / 10) {
    div *= 10;
    ndigits++;
  }

  if (len == 0) {
    len = ndigits;
  }

  /* Pad with leading zeros */
  for (; len > ndigits; len--) {
    status = ares_buf_append_byte(buf, '0');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* Truncate: drop the most significant digits beyond len */
  for (; ndigits > len; ndigits--) {
    num %= div;
    div /= 10;
  }

  /* Most significant digit first */
  for (; ndigits > 0; ndigits--) {
    status = ares_buf_append_byte(buf, (unsigned char)('0' + (num / div)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    num %= div;
    div /= 10;
  }
  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_num_hex(ares_buf_t *buf, size_t num, size_t len)
{
  size_t                     i;
  const size_t               max_nibbles = sizeof(num) * 2;
  static const unsigned char hexbytes[]  = "0123456789ABCDEF";

  if (len == 0) {
    len = ares_count_hexdigits(num);
  }

  for (i = len; i > 0; i--) {
    unsigned char ch;
    ares_status_t status;

    if (i > max_nibbles) {
      ch = '0';
    } else {
      ch = hexbytes[(num >> ((i - 1) * 4)) & 0xF];
    }

    status = ares_buf_append_byte(buf, ch);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_hexbytes(
  ares_buf_t *buf, const unsigned char * ARES_COUNTED_BY(len) data, size_t len)
{
  size_t i;

  if (len == 0) {
    return ARES_SUCCESS;
  }

  if (buf == NULL || data == NULL) {
    return ARES_EFORMERR;
  }

  for (i = 0; i < len; i++) {
    ares_status_t status = ares_buf_append_num_hex(buf, data[i], 2);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

ares_status_t ares_buf_append_str(ares_buf_t *buf, const char *str)
{
  return ares_buf_append(buf, (const unsigned char *)ARES_STR_BOUNDS(str),
                         ares_strlen(str));
}

static ares_status_t
  ares_buf_hexdump_line(ares_buf_t *buf, size_t idx,
                        const unsigned char * ARES_COUNTED_BY(len) data,
                        size_t                                     len)
{
  size_t        i;
  ares_status_t status;

  /* Address */
  status = ares_buf_append_num_hex(buf, idx, 6);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* | */
  status = ares_buf_append_str(buf, " | ");
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < 16; i++) {
    if (i >= len) {
      status = ares_buf_append_str(buf, "  ");
    } else {
      status = ares_buf_append_num_hex(buf, data[i], 2);
    }
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_byte(buf, ' ');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* | */
  status = ares_buf_append_str(buf, " | ");
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < 16; i++) {
    if (i >= len) {
      break;
    }
    status = ares_buf_append_byte(buf, ares_isprint(data[i]) ? data[i] : '.');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ares_buf_append_byte(buf, '\n');
}

ares_status_t ares_buf_hexdump(ares_buf_t                                *buf,
                               const unsigned char * ARES_COUNTED_BY(len) data,
                               size_t                                     len)
{
  size_t i;

  /* Each line is 16 bytes */
  for (i = 0; i < len; i += 16) {
    ares_status_t status;
    status = ares_buf_hexdump_line(buf, i, data + i, len - i);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

ares_status_t ares_buf_load_file(const char *filename, ares_buf_t *buf)
{
  FILE          *fp        = NULL;
  unsigned char *ptr       = NULL;
  size_t         len       = 0;
  size_t         ptr_len   = 0;
  long           ftell_len = 0;
  ares_status_t  status;

  if (filename == NULL || buf == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  fp = ARES_SET_SINGLE(FILE *, fopen(filename, "rb"));
  if (fp == NULL) {
    int error = errno;
    switch (error) {
      case ENOENT:
      case ESRCH:
        status = ARES_ENOTFOUND;
        goto done;
      default:
        DEBUGF(fprintf(stderr, "fopen() failed with error: %d %s\n", error,
                       strerror(error)));
        DEBUGF(fprintf(stderr, "Error opening file: %s\n", filename));
        status = ARES_EFILE;
        goto done;
    }
  }

  if (setvbuf(fp, NULL, _IONBF, 0) != 0) {
    status = ARES_EFILE; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;           /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Get length portably, fstat() is POSIX, not C */
  if (fseek(fp, 0, SEEK_END) != 0) {
    status = ARES_EFILE; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;           /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ftell_len = ftell(fp);
  if (ftell_len < 0) {
    status = ARES_EFILE; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;           /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* fopen() can succeed on a directory, and on Linux ext4 fseek(SEEK_END)/
   * ftell() then report LONG_MAX.  Reject that as a file error rather than
   * attempting to allocate LONG_MAX bytes and returning ARES_ENOMEM. */
  if (ftell_len == LONG_MAX) {
    status = ARES_EFILE;
    goto done;
  }
  len = (size_t)ftell_len;

  if (fseek(fp, 0, SEEK_SET) != 0) {
    status = ARES_EFILE; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;           /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (len == 0) {
    status = ARES_SUCCESS; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;             /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Read entire data into buffer */
  ptr_len = len;
  ptr     = ares_buf_append_start(buf, &ptr_len);
  if (ptr == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  ptr_len = fread(ptr, 1, len, fp);
  if (ptr_len != len) {
    status = ARES_EFILE; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;           /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ares_buf_append_finish(buf, len);
  status = ARES_SUCCESS;

done:
  if (fp != NULL) {
    fclose(fp);
  }
  return status;
}

ARES_UNSAFE_BUFFERS_END
