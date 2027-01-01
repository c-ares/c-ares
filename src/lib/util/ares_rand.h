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
#ifndef __ARES_RAND_H
#define __ARES_RAND_H

struct ares_rand_state;
typedef struct ares_rand_state ares_rand_state;

ares_rand_state *ares_init_rand_state(void);
void ares_destroy_rand_state(ares_rand_state *state);
/*! Discard the cached random bytes and reinitialize the random source, as
 *  needed after the address space was cloned without a fork.
 *
 *  \param[in] state  Initialized random state
 */
void ares_rand_state_reinit(ares_rand_state *state);
void ares_rand_bytes(ares_rand_state *state, unsigned char *buf, size_t len);

/*! Fill a buffer with random bytes without an existing random state, for a
 *  key that is generated once.  Uses the same random sources, in the same
 *  order, as ares_rand_bytes(), but allocates no memory and reads only the
 *  bytes that were asked for.
 *
 *  \param[out] buf  Buffer to fill
 *  \param[in]  len  Number of bytes to write to buf
 */
void ares_rand_bytes_once(unsigned char *buf, size_t len);

#endif
