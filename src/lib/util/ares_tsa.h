/* MIT License
 *
 * Copyright (c) 2026 The c-ares project and its contributors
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
#ifndef __ARES__TSA_H
#define __ARES__TSA_H

/* Thread safety analysis annotations.
 *
 * These describe which lock protects which data so that Clang's
 * -Wthread-safety analysis can report a field or global that is read or
 * written without the lock being held.  The annotations are only enabled
 * when the compiler supports them; everywhere else the macros expand to
 * nothing, so no other compiler in the build matrix is affected.
 *
 * Annotations belong on declarations only.  Putting them on a definition
 * makes Clang assume the function leaves the lock held and it reports
 * "mutex is still held at the end of function".
 *
 * Usage:
 *   struct my_mutex ARES_CAPABILITY("my_mutex") { ... };
 *   static int counter ARES_GUARDED_BY(*my_lock);
 *   void my_lock_fn(my_mutex_t *m)   ARES_ACQUIRE(*m);
 *   void my_unlock_fn(my_mutex_t *m) ARES_RELEASE(*m);
 *
 * The pointer form (ARES_GUARDED_BY(*x), ARES_ACQUIRE(*m)) is required when
 * the lock is held through a pointer; the plain form does not resolve.
 */

#if defined(__has_attribute)
#  if __has_attribute(capability) && __has_attribute(guarded_by) && \
    __has_attribute(acquire_capability) && __has_attribute(release_capability)
#    define ARES_TSA_ENABLED 1
#  endif
#endif

/* Field annotations are only usable where the compiler can resolve a sibling
 * struct member inside guarded_by() in C.  Older clang cannot, and errors with
 * "use of undeclared identifier".  The lock-function annotations do not have
 * that problem, so only guarded_by is gated here. */
#if defined(__clang__) && __clang_major__ >= 20
#  define ARES_TSA_FIELDS 1
#endif

#ifdef ARES_TSA_ENABLED
#  define ARES_CAPABILITY(x) __attribute__((capability(x)))
#  ifdef ARES_TSA_FIELDS
#    define ARES_GUARDED_BY(x) __attribute__((guarded_by(x)))
#  else
#    define ARES_GUARDED_BY(x)
#  endif
#  define ARES_ACQUIRE(x) __attribute__((acquire_capability(x)))
#  define ARES_RELEASE(x) __attribute__((release_capability(x)))
/* Applied to the primitive lock/unlock definitions.  Clang's analysis cannot
 * see through a call to pthread_mutex_lock()/EnterCriticalSection(), so it
 * would report that the declared capability is never acquired.  The
 * declarations carry the contract; the bodies are exempt. */
#  define ARES_NO_TSA __attribute__((no_thread_safety_analysis))
/* The function requires the named capability to be held by its caller. */
#  define ARES_REQUIRES(x) __attribute__((requires_capability(x)))
#else
#  define ARES_CAPABILITY(x)
#  define ARES_GUARDED_BY(x)
#  define ARES_ACQUIRE(x)
#  define ARES_RELEASE(x)
#  define ARES_NO_TSA
#  define ARES_REQUIRES(x)
#endif

#endif /* __ARES__TSA_H */
