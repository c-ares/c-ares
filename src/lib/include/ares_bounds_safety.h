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
#ifndef __ARES_BOUNDS_SAFETY_H
#define __ARES_BOUNDS_SAFETY_H

/* Annotations for clang's -fbounds-safety, which checks every access through a
 * pointer at run time.  See "Bounds safety" in src/lib/CMakeLists.txt for the
 * files that are built with it.  In these files:
 *
 *  - A pointer in a struct, a parameter or a return value points to a single
 *    object, unless it has one of the annotations below.
 *  - A local pointer knows the bounds of the memory it was assigned from and
 *    needs no annotation.
 *  - const char * is a NUL-terminated string.
 *  - A pointer and the variable with its size must be assigned together, in
 *    adjacent statements.
 *
 * The annotations don't change the ABI, and for other files and compilers they
 * expand to nothing. */
#ifdef CARES_HAVE_BOUNDS_SAFETY
#  include <ptrcheck.h>

/*! The pointer is NULL or points to cnt elements. */
#  define ARES_COUNTED_BY(cnt) __counted_by_or_null(cnt)

/*! The pointer is NULL or points to size bytes. */
#  define ARES_SIZED_BY(size) __sized_by_or_null(size)

/*! The pointer is NULL or points to a NUL-terminated string.  Needed for
 *  char *, but not for const char *. */
#  define ARES_NUL_TERMINATED __null_terminated

/*! The local pointer points to a single object.  Needed if it is assigned from
 *  a void *, which has no size. */
#  define ARES_SINGLE __single

/*! The return value of a static function keeps the bounds of the pointer that
 *  is returned. */
#  define ARES_INDEXABLE __bidi_indexable

/*! Get the bounds of a NUL-terminated string.  They include the terminator.
 *
 *  \param[in] str  String, may be NULL.  Evaluated twice. */
#  define ARES_STR_BOUNDS(str) \
    ((str) == NULL ? NULL : __unsafe_null_terminated_to_indexable(str))

/*! Convert a buffer to a NUL-terminated string.
 *
 *  \param[in] ptr  Start of the string
 *  \param[in] nul  Pointer to its terminator, which is checked */
#  define ARES_STR_FROM_BUF(ptr, nul) \
    __unsafe_null_terminated_from_indexable(ptr, nul)

/*! Set the bounds of a pointer that has none, such as a void *.
 *
 *  \param[in] type  Type of the result
 *  \param[in] ptr   Pointer
 *  \param[in] size  Size in bytes */
#  define ARES_SET_BOUNDS(type, ptr, size) \
    __unsafe_forge_bidi_indexable(type, ptr, size)

/*! Same as ARES_SET_BOUNDS(), for a single object.  For the return value of a
 *  system function: glibc's headers, unlike Apple's, have no annotations. */
#  define ARES_SET_SINGLE(type, ptr) __unsafe_forge_single(type, ptr)

/*! Same as ARES_SET_BOUNDS(), for an array that ends with a zero element. */
#  define ARES_SET_NUL_TERMINATED(type, ptr) \
    __unsafe_forge_null_terminated(type, ptr)
#else
#  define ARES_COUNTED_BY(cnt)
#  define ARES_SIZED_BY(size)
#  define ARES_NUL_TERMINATED
#  define ARES_SINGLE
#  define ARES_INDEXABLE
#  define ARES_STR_BOUNDS(str)               (str)
#  define ARES_STR_FROM_BUF(ptr, nul)        (ptr)
#  define ARES_SET_BOUNDS(type, ptr, size)   ((type)(ptr))
#  define ARES_SET_SINGLE(type, ptr)         ((type)(ptr))
#  define ARES_SET_NUL_TERMINATED(type, ptr) ((type)(ptr))
#endif

#endif
