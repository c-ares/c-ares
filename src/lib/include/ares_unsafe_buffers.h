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
#ifndef __ARES_UNSAFE_BUFFERS_H
#define __ARES_UNSAFE_BUFFERS_H

/*! Marks an access through a raw pointer that is known to stay in bounds,
 *  such as an index into a fixed table, a walk over a string up to its
 *  terminator or an index checked against the element count passed with the
 *  array.  Every library source is held to clang's -Wunsafe-buffer-usage (see
 *  "Safe Buffers" in src/lib/CMakeLists.txt).  Never use it for a position or
 *  length that was read from a buffer, that is what ares_buf is for.
 *
 *  \param[in] expr  The expression that does the access
 *  \return The value of expr */
#ifdef CARES_HAVE_UNSAFE_BUFFER_PRAGMA
#  define ARES_UNSAFE_BUFFERS(expr)                  \
    _Pragma("clang unsafe_buffer_usage begin")(expr) \
      _Pragma("clang unsafe_buffer_usage end")
#else
#  define ARES_UNSAFE_BUFFERS(expr) (expr)
#endif

/*! Starts a region of raw buffer access that clang's -Wunsafe-buffer-usage
 *  does not warn about, up to the matching ARES_UNSAFE_BUFFERS_END.  Only for
 *  the implementations of the raw buffer primitives that the rest of the
 *  library uses instead of raw buffers (ares_buf, ares_str, the data
 *  structures in dsa/, ares_rand, the legacy inet_* code) and for code that
 *  can not be written as an expression for ARES_UNSAFE_BUFFERS(), such as a
 *  statement-like system macro.  Always put a comment next to it that says
 *  why the region needs raw buffer access.  Everywhere else, mark each access
 *  with ARES_UNSAFE_BUFFERS().  Regions do not nest, and ARES_UNSAFE_BUFFERS()
 *  must not be used inside one: clang rejects a nested unsafe_buffer_usage
 *  pragma as an error.  Expands to nothing for compilers without the
 *  warning, so they never see the pragma. */
#ifdef CARES_HAVE_UNSAFE_BUFFER_PRAGMA
#  define ARES_UNSAFE_BUFFERS_BEGIN _Pragma("clang unsafe_buffer_usage begin")
#else
#  define ARES_UNSAFE_BUFFERS_BEGIN
#endif

/*! Ends a region started with ARES_UNSAFE_BUFFERS_BEGIN.  Expands to nothing
 *  for compilers without clang's -Wunsafe-buffer-usage. */
#ifdef CARES_HAVE_UNSAFE_BUFFER_PRAGMA
#  define ARES_UNSAFE_BUFFERS_END _Pragma("clang unsafe_buffer_usage end")
#else
#  define ARES_UNSAFE_BUFFERS_END
#endif

#endif
