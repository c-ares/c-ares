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
#ifndef HEADER_CARES_STRSPLIT_H
#define HEADER_CARES_STRSPLIT_H

#include "ares.h"
#include "ares_array.h"

/*! Split a string on delms skipping empty or duplicate elements, returning
 *  the elements in an array object.
 *
 *  Duplicate tokens are matched case-insensitively. Tokens may contain
 *  validated UTF-8 in addition to printable ASCII. Input containing no usable
 *  entries (NULL, empty, delimiters only, or invalid UTF-8) succeeds with zero
 *  elements so callers can distinguish unusable input from allocation failure.
 *
 *  \param[in]  in    String to split. May be NULL or empty.
 *  \param[in]  delms String of characters to treat as a delimiter.
 *  \param[out] arr   Array of allocated C strings (char * members), or NULL
 *                    when there are no elements.  Removing a member frees
 *                    its string.  Free with ares_array_destroy().
 *  \return ARES_SUCCESS, ARES_ENOMEM on allocation failure, or ARES_EFORMERR
 *          on invalid arguments.
 */
ares_status_t ares_strsplit_array(const char *in, const char *delms,
                                  ares_array_t **arr);

/*! Free an array of owned strings.
 *  \param[in] elms     Array to free
 *  \param[in] num_elm  Number of strings
 */
void ares_strsplit_free(char **elms, size_t num_elm);

/*! Append a copy to an array of owned strings. Create the array on demand.
 *  \param[in,out] arr  String array or pointer to a NULL array
 *  \param[in]     str  String to copy
 *  \return ARES_SUCCESS or ARES_ENOMEM
 */
ares_status_t ares_str_array_append(ares_array_t **arr, const char *str);

/*! Borrow a string until its owning array is modified or destroyed.
 *  \param[in] arr  Array of owned strings
 *  \param[in] idx  Zero-based index
 *  \return The string, or NULL if the index is out of range
 */
const char *ares_str_array_at(const ares_array_t *arr, size_t idx);

#endif /* HEADER_CARES_STRSPLIT_H */
