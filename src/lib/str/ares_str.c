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
#include "ares_str.h"

#include <errno.h>
#include <limits.h>

#ifdef HAVE_STDINT_H
#  include <stdint.h>
#endif

/* ares_str implements the string and character primitives that the rest of the
 * library uses instead of walking raw strings, so it walks them itself: up to
 * the terminator, a length passed with the string, or within fixed lookup
 * tables. */
ARES_UNSAFE_BUFFERS_BEGIN

size_t ares_strnlen(const char * ARES_COUNTED_BY(maxlen) str, size_t maxlen)
{
  const char *p = NULL;
  if (str == NULL) {
    return 0;
  }
#ifdef HAVE_STRNLEN
  (void)p;
  return strnlen(str, maxlen);
#else
  if ((p = memchr(str, 0, maxlen)) == NULL) {
    return maxlen;
  } else {
    return (size_t)(p - str);
  }
#endif /* HAVE_STRNLEN */
}

size_t ares_strlen(const char *str)
{
  if (str == NULL) {
    return 0;
  }

  return strlen(str);
}

char * ARES_NUL_TERMINATED ares_strdup(const char *s1)
{
  size_t len;
  char  *out;

  if (s1 == NULL) {
    return NULL;
  }

  len = ares_strlen(s1);

  /* Don't see how this is possible */
  if (len == SIZE_MAX) {
    return NULL; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  out = ares_malloc(len + 1);
  if (out == NULL) {
    return NULL;
  }

  if (len) {
    memcpy(out, ARES_STR_BOUNDS(s1), len);
  }

  out[len] = 0;
  return ARES_STR_FROM_BUF(out, out + len);
}

size_t ares_strcpy(char * ARES_COUNTED_BY(dest_size) dest, const char *src,
                   size_t dest_size)
{
  size_t len = 0;

  if (dest == NULL || dest_size == 0) {
    return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  len = ares_strlen(src);

  if (len >= dest_size) {
    len = dest_size - 1;
  }

  if (len) {
    memcpy(dest, ARES_STR_BOUNDS(src), len);
  }

  dest[len] = 0;
  return len;
}

ares_bool_t ares_str_isnum(const char *str)
{
  if (str == NULL || *str == 0) {
    return ARES_FALSE;
  }

  for (; *str != 0; str++) {
    if (!ares_isdigit(*str)) {
      return ARES_FALSE;
    }
  }
  return ARES_TRUE;
}

ares_bool_t ares_str_parse_uint(const char *str, unsigned long max,
                                unsigned int *out)
{
  unsigned long val = 0;

  if (str == NULL || out == NULL || *str == 0) {
    return ARES_FALSE;
  }

  /* out is unsigned int, so a max above UINT_MAX would let the result truncate
   * silently on assignment.  Cap it.  Only needed where unsigned long is wider
   * than unsigned int; elsewhere the comparison is always false. */
#if ULONG_MAX > UINT_MAX
  if (max > UINT_MAX) {
    max = UINT_MAX;
  }
#endif

  for (; *str != 0; str++) {
    unsigned long digit;

    if (!ares_isdigit(*str)) {
      return ARES_FALSE;
    }

    digit = (unsigned long)(*str - '0');
    if (digit > max || val > (max - digit) / 10) {
      return ARES_FALSE;
    }
    val = (val * 10) + digit;
  }

  *out = (unsigned int)val;
  return ARES_TRUE;
}

ares_bool_t ares_parse_port(const char *str, unsigned short *port,
                            ares_bool_t allow_zero)
{
  unsigned int val;

  if (port == NULL) {
    return ARES_FALSE;
  }

  if (!ares_str_parse_uint(str, 65535UL, &val)) {
    return ARES_FALSE;
  }

  if (!allow_zero && val == 0) {
    return ARES_FALSE;
  }

  *port = (unsigned short)val;

  return ARES_TRUE;
}

ares_bool_t ares_str_isalnum(const char *str)
{
  if (str == NULL || *str == 0) {
    return ARES_FALSE;
  }

  for (; *str != 0; str++) {
    if (!ares_isdigit(*str) && !ares_isalpha(*str)) {
      return ARES_FALSE;
    }
  }
  return ARES_TRUE;
}

void ares_str_rtrim(char * ARES_NUL_TERMINATED str)
{
  char  *ptr;
  size_t i;

  if (str == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ptr = ARES_STR_BOUNDS(str);
  for (i = ares_strlen(str); i > 0; i--) {
    if (!ares_isspace(ptr[i - 1])) {
      break;
    }
  }
  ptr[i] = 0;
}

void ares_str_ltrim(char * ARES_NUL_TERMINATED str)
{
  char  *ptr;
  size_t len;
  size_t start = 0;

  if (str == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ptr = ARES_STR_BOUNDS(str);
  len = ares_strlen(str);

  /* ares_isspace() is false for the terminator */
  while (ares_isspace(ptr[start])) {
    start++;
  }

  if (start == 0) {
    return;
  }

  /* Move the terminator too */
  memmove(ptr, ptr + start, len - start + 1);
}

void ares_str_trim(char * ARES_NUL_TERMINATED str)
{
  ares_str_ltrim(str);
  ares_str_rtrim(str);
}

/* tolower() is locale-specific.  Use a lookup table fast conversion that only
 * operates on ASCII */
static const unsigned char ares_tolower_lookup[] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
  0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
  0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
  0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33,
  0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
  0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D,
  0x6E, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A,
  0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
  0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74,
  0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81,
  0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E,
  0x8F, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B,
  0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
  0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5,
  0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1, 0xC2,
  0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
  0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC,
  0xDD, 0xDE, 0xDF, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9,
  0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6,
  0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF
};

unsigned char ares_tolower(unsigned char c)
{
  return ares_tolower_lookup[c];
}

const char *ares_strchr(const char *str, char c)
{
  unsigned char        ch = (unsigned char)c;
  const unsigned char *ptr;
  const unsigned char *found;
  size_t               len;

  if (str == NULL || c == '\0') {
    return NULL;
  }

  ptr   = (const unsigned char *)ARES_STR_BOUNDS(str);
  len   = ares_strlen(str);
  found = ares_memmem(ptr, len, &ch, 1);
  if (found == NULL) {
    return NULL;
  }

  return ARES_STR_FROM_BUF((const char *)ptr + (found - ptr),
                           (const char *)ptr + len);
}

char * ARES_NUL_TERMINATED ares_strchr_mut(char * ARES_NUL_TERMINATED str,
                                           char                       c)
{
  unsigned char  ch = (unsigned char)c;
  unsigned char *ptr;
  unsigned char *found;
  size_t         len;

  if (str == NULL || c == '\0') {
    return NULL;
  }

  ptr   = (unsigned char *)ARES_STR_BOUNDS(str);
  len   = ares_strlen(str);
  found = ares_memmem(ptr, len, &ch, 1);
  if (found == NULL) {
    return NULL;
  }

  return ARES_STR_FROM_BUF((char *)ptr + (found - ptr), (char *)ptr + len);
}

ares_bool_t ares_xdigit_val(unsigned char c, unsigned int *val)
{
  if (val == NULL) {
    return ARES_FALSE;
  }

  if (ares_isdigit(c)) {
    *val = (unsigned int)(c - '0');
  } else if (c >= 'a' && c <= 'f') {
    *val = (unsigned int)(c - 'a') + 10;
  } else if (c >= 'A' && c <= 'F') {
    *val = (unsigned int)(c - 'A') + 10;
  } else {
    return ARES_FALSE;
  }
  return ARES_TRUE;
}

void ares_str_lower(char * ARES_NUL_TERMINATED str)
{
  if (str == NULL) {
    return;
  }

  for (; *str != 0; str++) {
    *str = (char)ares_tolower((unsigned char)*str);
  }
}

unsigned char *ares_memmem(
  const unsigned char * ARES_COUNTED_BY(big_len) big, size_t big_len,
  const unsigned char * ARES_COUNTED_BY(little_len) little, size_t little_len)
{
  unsigned char *ptr;

  if (big == NULL || little == NULL || big_len == 0 || little_len == 0) {
    return NULL;
  }

#ifdef HAVE_MEMMEM
  ptr = ARES_SET_BOUNDS(unsigned char *,
                        memmem(big, big_len, little, little_len), little_len);
  return ptr;
#else
  while (1) {
    ptr = memchr(big, little[0], big_len);
    if (ptr == NULL) {
      break;
    }

    big_len -= (size_t)(ptr - big);
    big      = ptr;
    if (big_len < little_len) {
      break;
    }

    if (memcmp(big, little, little_len) == 0) {
      return ptr;
    }

    big++;
    big_len--;
  }

  return NULL;
#endif
}

ares_bool_t ares_memeq(const unsigned char * ARES_COUNTED_BY(len) ptr,
                       const unsigned char * ARES_COUNTED_BY(len) val,
                       size_t                                     len)
{
  return memcmp(ptr, val, len) == 0 ? ARES_TRUE : ARES_FALSE;
}

ares_bool_t ares_memeq_ci(const unsigned char * ARES_COUNTED_BY(len) ptr,
                          const unsigned char * ARES_COUNTED_BY(len) val,
                          size_t                                     len)
{
  size_t i;
  for (i = 0; i < len; i++) {
    if (ares_tolower_lookup[ptr[i]] != ares_tolower_lookup[val[i]]) {
      return ARES_FALSE;
    }
  }
  return ARES_TRUE;
}

ares_bool_t ares_is_hostname(const char *str)
{
  if (str == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  for (; *str != 0; str++) {
    if (!ares_is_hostnamech(*str)) {
      return ARES_FALSE;
    }
  }
  return ARES_TRUE;
}

ares_bool_t ares_str_isprint(const char * ARES_COUNTED_BY(len) str, size_t len)
{
  size_t i;

  if (str == NULL && len != 0) {
    return ARES_FALSE;
  }

  for (i = 0; i < len; i++) {
    if (!ares_isprint(str[i])) {
      return ARES_FALSE;
    }
  }
  return ARES_TRUE;
}

int ares_strcmp(const char *a, const char *b)
{
  if (a == NULL && b == NULL) {
    return 0;
  }

  if (a != NULL && b == NULL) {
    if (*a == 0) {
      return 0;
    }
    return 1;
  }

  if (a == NULL && b != NULL) {
    if (*b == 0) {
      return 0;
    }
    return -1;
  }

  return strcmp(a, b);
}

int ares_strncmp(const char *a, const char *b, size_t n)
{
  if (n == 0) {
    return 0;
  }

  if (a == NULL && b == NULL) {
    return 0;
  }

  if (a != NULL && b == NULL) {
    if (*a == 0) {
      return 0;
    }
    return 1;
  }

  if (a == NULL && b != NULL) {
    if (*b == 0) {
      return 0;
    }
    return -1;
  }

  return strncmp(a, b, n);
}

int ares_strcasecmp(const char *a, const char *b)
{
  if (a == NULL && b == NULL) {
    return 0;
  }

  if (a != NULL && b == NULL) {
    if (*a == 0) {
      return 0;
    }
    return 1;
  }

  if (a == NULL && b != NULL) {
    if (*b == 0) {
      return 0;
    }
    return -1;
  }

  /* Fold with ares_tolower(), not libc strcasecmp()/stricmp(): those follow
   * LC_CTYPE.  glibc does not fold 'I' to 'i' in the Turkish and Azeri
   * locales, and macOS folds the Latin-1 letters 0xC0-0xDE in UTF-8 locales.
   * DNS names are case-insensitive over ASCII only (RFC 4343, section 3). */
  for (;; a++, b++) {
    int c1 = ares_tolower((unsigned char)*a);
    int c2 = ares_tolower((unsigned char)*b);
    if (c1 != c2) {
      return c1 - c2;
    }
    if (!c1) {
      break;
    }
  }
  return 0;
}

int ares_strncasecmp(const char *a, const char *b, size_t n)
{
  if (n == 0) {
    return 0;
  }

  if (a == NULL && b == NULL) {
    return 0;
  }

  if (a != NULL && b == NULL) {
    if (*a == 0) {
      return 0;
    }
    return 1;
  }

  if (a == NULL && b != NULL) {
    if (*b == 0) {
      return 0;
    }
    return -1;
  }

  /* ASCII-only fold, see ares_strcasecmp() */
  for (; n > 0; n--, a++, b++) {
    int c1 = ares_tolower((unsigned char)*a);
    int c2 = ares_tolower((unsigned char)*b);
    if (c1 != c2) {
      return c1 - c2;
    }
    if (!c1) {
      break;
    }
  }
  return 0;
}

ares_bool_t ares_strcaseeq(const char *a, const char *b)
{
  return ares_strcasecmp(a, b) == 0 ? ARES_TRUE : ARES_FALSE;
}

ares_bool_t ares_strcaseeq_max(const char *a, const char *b, size_t n)
{
  return ares_strncasecmp(a, b, n) == 0 ? ARES_TRUE : ARES_FALSE;
}

ares_bool_t ares_str_caseendswith(const char *str, const char *suffix)
{
  size_t      str_len    = ares_strlen(str);
  size_t      suffix_len = ares_strlen(suffix);
  const char *ptr;

  if (suffix_len == 0) {
    return ARES_TRUE;
  }

  if (str == NULL || suffix == NULL || suffix_len > str_len) {
    return ARES_FALSE;
  }

  ptr = ARES_STR_BOUNDS(str);
  return ares_strcaseeq(
    ARES_STR_FROM_BUF(ptr + (str_len - suffix_len), ptr + str_len), suffix);
}

ares_bool_t ares_str_casestrip_suffix(char * ARES_NUL_TERMINATED str,
                                      const char                *suffix)
{
  char  *ptr;
  size_t str_len;
  size_t suffix_len;

  suffix_len = ares_strlen(suffix);
  if (str == NULL || suffix_len == 0 || !ares_str_caseendswith(str, suffix)) {
    return ARES_FALSE;
  }

  str_len                   = ares_strlen(str);
  ptr                       = ARES_STR_BOUNDS(str);
  ptr[str_len - suffix_len] = '\0';
  return ARES_TRUE;
}

ares_bool_t ares_str_append(char * ARES_COUNTED_BY(dest_size) dest,
                            const char *src, size_t dest_size)
{
  size_t dest_len;
  size_t src_len;

  if (dest == NULL || dest_size == 0) {
    return ARES_FALSE;
  }

  if (src == NULL) {
    src = "";
  }

  dest_len = ares_strnlen(dest, dest_size);
  src_len  = ares_strlen(src);
  if (dest_len == dest_size || src_len >= dest_size - dest_len) {
    return ARES_FALSE;
  }

  memcpy(dest + dest_len, ARES_STR_BOUNDS(src), src_len + 1);
  return ARES_TRUE;
}

ares_bool_t ares_streq(const char *a, const char *b)
{
  return ares_strcmp(a, b) == 0 ? ARES_TRUE : ARES_FALSE;
}

ares_bool_t ares_streq_max(const char *a, const char *b, size_t n)
{
  return ares_strncmp(a, b, n) == 0 ? ARES_TRUE : ARES_FALSE;
}

void ares_free_array(void *arrp, size_t nmembers, void (*freefunc)(void *))
{
  if (arrp == NULL) {
    return;
  }

  if (freefunc != NULL) {
    if (nmembers == SIZE_MAX) {
      void ** ARES_NUL_TERMINATED ptr = ARES_SET_NUL_TERMINATED(void **, arrp);
      for (; *ptr != NULL; ptr++) {
        freefunc(*ptr);
      }
    } else {
      void **arr = ARES_SET_BOUNDS(void **, arrp, nmembers * sizeof(*arr));
      size_t i;
      for (i = 0; i < nmembers; i++) {
        freefunc(arr[i]);
      }
    }
  }

  ares_free(arrp);
}

void ares_free_str_member(void *member)
{
  char ** ARES_SINGLE str = member;
  ares_free(*str);
}

ARES_UNSAFE_BUFFERS_END
