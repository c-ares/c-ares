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
#include <limits.h>

/* Uses public domain code snippets from
 * http://graphics.stanford.edu/~seander/bithacks.html */

static unsigned int ares_round_up_pow2_u32(unsigned int n)
{
  /* NOTE: if already a power of 2, will return itself, not the next */
  n--;
  n |= n >> 1;
  n |= n >> 2;
  n |= n >> 4;
  n |= n >> 8;
  n |= n >> 16;
  n++;
  return n;
}

static ares_uint64_t ares_round_up_pow2_u64(ares_uint64_t n)
{
  /* NOTE: if already a power of 2, will return itself, not the next */
  n--;
  n |= n >> 1;
  n |= n >> 2;
  n |= n >> 4;
  n |= n >> 8;
  n |= n >> 16;
  n |= n >> 32;
  n++;
  return n;
}

ares_bool_t ares_is_64bit(void)
{
#ifdef _MSC_VER
#  pragma warning(push)
#  pragma warning(disable : 4127)
#endif

  return (sizeof(size_t) == 4) ? ARES_FALSE : ARES_TRUE;

#ifdef _MSC_VER
#  pragma warning(pop)
#endif
}

size_t ares_round_up_pow2(size_t n)
{
  if (ares_is_64bit()) {
    return (size_t)ares_round_up_pow2_u64((ares_uint64_t)n);
  }

  return (size_t)ares_round_up_pow2_u32((unsigned int)n);
}

size_t ares_log2(size_t n)
{
  /* Floor of log2(n), 0 for n == 0.  The previous de Bruijn table
   * lookup only gave a meaningful answer for powers of two (the sole
   * caller passes ares_round_up_pow2()) and indexed a raw array, which
   * kept this file on the -Wunsafe-buffer-usage exemption list.  A
   * branchy binary search needs no table and defines every input.
   * Widening to ares_uint64_t keeps the 32-bit shift well-defined on
   * platforms where size_t is only 32 bits. */
  ares_uint64_t v      = (ares_uint64_t)n;
  size_t        result = 0;

  if (v >= ((ares_uint64_t)1 << 32)) {
    result += 32;
    v >>= 32;
  }
  if (v >= ((ares_uint64_t)1 << 16)) {
    result += 16;
    v >>= 16;
  }
  if (v >= ((ares_uint64_t)1 << 8)) {
    result += 8;
    v >>= 8;
  }
  if (v >= ((ares_uint64_t)1 << 4)) {
    result += 4;
    v >>= 4;
  }
  if (v >= ((ares_uint64_t)1 << 2)) {
    result += 2;
    v >>= 2;
  }
  if (v >= ((ares_uint64_t)1 << 1)) {
    result += 1;
  }
  return result;
}

size_t ares_count_hexdigits(size_t n)
{
  size_t digits;

  for (digits = 0; n > 0; digits++) {
    n /= 16;
  }
  if (digits == 0) {
    digits = 1;
  }

  return digits;
}

unsigned char ares_count_bits_u8(unsigned char x)
{
  /* Parallel bit DP (SWAR) instead of a 256-entry lookup table, so no
   * raw array indexing remains in this file. */
  unsigned int v = x;

  v = v - ((v >> 1) & 0x55);
  v = (v & 0x33) + ((v >> 2) & 0x33);
  v = (v + (v >> 4)) & 0x0F;
  return (unsigned char)v;
}

unsigned char ares_count_bits_u32(unsigned int x)
{
  return (unsigned char)(ares_count_bits_u8((unsigned char)(x & 0xFF)) +
                         ares_count_bits_u8((unsigned char)((x >> 8) & 0xFF)) +
                         ares_count_bits_u8((unsigned char)((x >> 16) & 0xFF)) +
                         ares_count_bits_u8((unsigned char)((x >> 24) & 0xFF)));
}

ares_bool_t ares_size_t_mul_overflow(size_t a, size_t b, size_t *res)
{
  if (a > 0 && b > SIZE_MAX / a) {
    return ARES_TRUE;
  }
  *res = a * b;
  return ARES_FALSE;
}

ares_bool_t ares_size_t_add_overflow(size_t a, size_t b, size_t *res)
{
  if (a > SIZE_MAX - b) {
    return ARES_TRUE;
  }
  *res = a + b;
  return ARES_FALSE;
}

int ares_dns_ttl_as_int(unsigned int ttl)
{
  return (ttl > INT_MAX) ? INT_MAX : (int)ttl;
}
