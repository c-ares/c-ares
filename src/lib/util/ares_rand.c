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
#include <stdlib.h>

/* Older MacOS versions require including AvailabilityMacros.h before
 * sys/random.h */
#ifdef HAVE_AVAILABILITYMACROS_H
#  include <AvailabilityMacros.h>
#endif

#ifdef HAVE_SYS_RANDOM_H
#  include <sys/random.h>
#endif


typedef enum {
  ARES_RAND_OS   = 1 << 0, /* OS-provided such as RtlGenRandom or arc4random */
  ARES_RAND_FILE = 1 << 1, /* OS file-backed random number generator */
  ARES_RAND_RC4  = 1 << 2  /* Internal RC4 based PRNG */
} ares_rand_backend;

#define ARES_RC4_KEY_LEN     32 /* 256 bits */
#define ARES_RC4_STATE_LEN   256
#define ARES_RAND_CACHE_SIZE 256

typedef struct ares_rand_rc4 {
  ares_array_t *S;
  size_t        i;
  size_t        j;
} ares_rand_rc4;

#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
static unsigned int ares_u32_from_ptr(void *addr)
{
  /* LCOV_EXCL_START: FallbackCode */
  if (ares_is_64bit()) {
    return (unsigned int)((((ares_uint64_t)addr >> 32) & 0xFFFFFFFF) ^
                          ((ares_uint64_t)addr & 0xFFFFFFFF));
  }
  return (unsigned int)((size_t)addr & 0xFFFFFFFF);
  /* LCOV_EXCL_STOP */
}
#endif

/* Initialize an rc4 key into keybuf as the last possible fallback. */
static ares_bool_t ares_rc4_generate_key(ares_rand_rc4 *rc4_state,
                                         ares_buf_t    *keybuf)
{
  /* LCOV_EXCL_START: FallbackCode */
  size_t i;

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
  /* For fuzzing, random should be deterministic */
  (void)rc4_state;
  srand(0);
#else
  {
    unsigned int   data;
    ares_timeval_t tv;

    /* Randomness is hard to come by.  Maybe the system randomizes heap and
     * stack addresses. Maybe the current timestamp gives us some randomness.
     * Use rc4_state (heap), &i (stack), and ares_tvnow(). */
    data = ares_u32_from_ptr(rc4_state);
    if (ares_buf_append(keybuf, (const unsigned char *)&data, sizeof(data)) !=
        ARES_SUCCESS) {
      return ARES_FALSE;
    }

    data = ares_u32_from_ptr(&i);
    if (ares_buf_append(keybuf, (const unsigned char *)&data, sizeof(data)) !=
        ARES_SUCCESS) {
      return ARES_FALSE;
    }

    ares_tvnow(&tv);
    data = (unsigned int)((tv.sec ^ tv.usec) & 0xFFFFFFFF);
    if (ares_buf_append(keybuf, (const unsigned char *)&data, sizeof(data)) !=
        ARES_SUCCESS) {
      return ARES_FALSE;
    }

    srand(ares_u32_from_ptr(rc4_state) ^ ares_u32_from_ptr(&i) ^
          (unsigned int)((tv.sec ^ tv.usec) & 0xFFFFFFFF));
  }
#endif

  for (i = ares_buf_len(keybuf); i < ARES_RC4_KEY_LEN; i++) {
    if (ares_buf_append_byte(keybuf, (unsigned char)(rand() % 256)) !=
        ARES_SUCCESS) {
      return ARES_FALSE;
    }
  }

  return ARES_TRUE;
  /* LCOV_EXCL_STOP */
}

#define ARES_SWAP_BYTE(a, b)           \
  do {                                 \
    unsigned char swapByte = *(a);     \
    *(a)                   = *(b);     \
    *(b)                   = swapByte; \
  } while (0)

static void ares_rc4_destroy(ares_rand_rc4 *rc4_state)
{
  /* LCOV_EXCL_START: FallbackCode */
  if (rc4_state == NULL) {
    return;
  }
  ares_array_destroy(rc4_state->S);
  rc4_state->S = NULL;
  rc4_state->i = 0;
  rc4_state->j = 0;
  /* LCOV_EXCL_STOP */
}

static ares_bool_t ares_rc4_init(ares_rand_rc4 *rc4_state, ares_buf_t *scratch)
{
  /* LCOV_EXCL_START: FallbackCode */
  ares_buf_t *keybuf     = scratch;
  ares_bool_t own_keybuf = ARES_FALSE;
  ares_bool_t reuse_s    = ARES_FALSE;
  size_t      i;
  size_t      j;

  if (keybuf == NULL) {
    keybuf = ares_buf_create();
    if (keybuf == NULL) {
      return ARES_FALSE;
    }
    own_keybuf = ARES_TRUE;
  } else {
    ares_buf_consume(keybuf, ares_buf_len(keybuf));
    ares_buf_reclaim(keybuf);
  }

  if (rc4_state->S != NULL &&
      ares_array_len(rc4_state->S) == ARES_RC4_STATE_LEN) {
    reuse_s = ARES_TRUE;
  } else {
    ares_rc4_destroy(rc4_state);
    rc4_state->S = ares_array_create(sizeof(unsigned char), NULL);
    if (rc4_state->S == NULL ||
        ares_array_set_size(rc4_state->S, ARES_RC4_STATE_LEN) != ARES_SUCCESS) {
      goto fail;
    }
  }

  if (!ares_rc4_generate_key(rc4_state, keybuf) ||
      ares_buf_len(keybuf) != ARES_RC4_KEY_LEN) {
    goto fail;
  }

  for (i = 0; i < ARES_RC4_STATE_LEN; i++) {
    unsigned char b = (unsigned char)(i & 0xFF);
    if (reuse_s) {
      unsigned char *si = ares_array_at(rc4_state->S, i);
      if (si == NULL) {
        goto fail;
      }
      *si = b;
    } else {
      if (ares_array_insertdata_last(rc4_state->S, &b) != ARES_SUCCESS) {
        goto fail;
      }
    }
  }

  for (i = 0, j = 0; i < ARES_RC4_STATE_LEN; i++) {
    unsigned char  kbyte = 0;
    unsigned char *si;
    unsigned char *sj;

    if (ares_buf_len(keybuf) == 0 &&
        ares_buf_set_position(keybuf, 0) != ARES_SUCCESS) {
      goto fail;
    }
    if (ares_buf_fetch_bytes(keybuf, &kbyte, 1) != ARES_SUCCESS) {
      goto fail;
    }

    si = ares_array_at(rc4_state->S, i);
    if (si == NULL) {
      goto fail;
    }

    j  = (j + *si + kbyte) % ARES_RC4_STATE_LEN;
    sj = ares_array_at(rc4_state->S, j);
    if (sj == NULL) {
      goto fail;
    }

    ARES_SWAP_BYTE(si, sj);
  }

  if (own_keybuf) {
    ares_buf_destroy(keybuf);
  } else {
    ares_buf_consume(keybuf, ares_buf_len(keybuf));
    ares_buf_reclaim(keybuf);
  }
  rc4_state->i = 0;
  rc4_state->j = 0;
  return ARES_TRUE;

fail:
  if (own_keybuf) {
    ares_buf_destroy(keybuf);
  } else {
    ares_buf_consume(keybuf, ares_buf_len(keybuf));
    ares_buf_reclaim(keybuf);
  }
  if (!reuse_s) {
    ares_rc4_destroy(rc4_state);
  }
  return ARES_FALSE;
  /* LCOV_EXCL_STOP */
}

/* Just outputs the key schedule, no need to XOR with any data since we have
 * none */
static ares_bool_t ares_rc4_prng(ares_rand_rc4 *rc4_state, ares_buf_t *dest,
                                 size_t len)
{
  /* LCOV_EXCL_START: FallbackCode */
  size_t i = rc4_state->i;
  size_t j = rc4_state->j;
  size_t req;
  size_t cnt;

  if (rc4_state->S == NULL ||
      ares_array_len(rc4_state->S) != ARES_RC4_STATE_LEN) {
    return ARES_FALSE;
  }

  if (len == 0) {
    return ARES_TRUE;
  }

  /* Pre-reserve destination space upfront so the byte loop cannot fail
   * partway after mutating S without updating rc4_state->i/j. */
  req = len;
  if (ares_buf_append_start(dest, &req) == NULL) {
    return ARES_FALSE;
  }
  ares_buf_append_finish(dest, 0);

  for (cnt = 0; cnt < len; cnt++) {
    unsigned char *si;
    unsigned char *sj;
    unsigned char *sk;

    i  = (i + 1) % ARES_RC4_STATE_LEN;
    si = ares_array_at(rc4_state->S, i);
    if (si == NULL) {
      return ARES_FALSE;
    }

    j  = (j + *si) % ARES_RC4_STATE_LEN;
    sj = ares_array_at(rc4_state->S, j);
    if (sj == NULL) {
      return ARES_FALSE;
    }

    ARES_SWAP_BYTE(si, sj);

    sk = ares_array_at(rc4_state->S,
                       ((size_t)*si + (size_t)*sj) % ARES_RC4_STATE_LEN);
    if (sk == NULL) {
      return ARES_FALSE;
    }

    if (ares_buf_append_byte(dest, *sk) != ARES_SUCCESS) {
      return ARES_FALSE;
    }
  }

  rc4_state->i = i;
  rc4_state->j = j;
  return ARES_TRUE;
  /* LCOV_EXCL_STOP */
}

struct ares_rand_state {
  ares_rand_backend type;
  ares_rand_backend bad_backends;

  FILE             *rand_file;
  ares_rand_rc4     rc4;

  /* Since except for RC4, random data will likely result in a syscall, lets
   * pre-pull 256 bytes at a time.  Every query will pull 2 bytes off this so
   * that means we should only need a syscall every 128 queries. 256bytes
   * appears to be a sweet spot that may be able to be served without
   * interruption */
  ares_buf_t       *cache;
};

/* Define RtlGenRandom = SystemFunction036.  This is in advapi32.dll.  There is
 * no need to dynamically load this, other software used widely does not.
 * http://blogs.msdn.com/michael_howard/archive/2005/01/14/353379.aspx
 * https://docs.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-rtlgenrandom
 */
#ifdef _WIN32
BOOLEAN WINAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);
#  ifndef RtlGenRandom
#    define RtlGenRandom(a, b) SystemFunction036(a, b)
#  endif
#endif


static ares_bool_t ares_init_rand_engine(ares_rand_state *state)
{
  if (state->cache != NULL) {
    ares_buf_consume(state->cache, ares_buf_len(state->cache));
    ares_buf_reclaim(state->cache);
  }

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
  /* For fuzzing, random should be deterministic */
  state->bad_backends |= ARES_RAND_OS | ARES_RAND_FILE;
#endif

#if defined(HAVE_ARC4RANDOM_BUF) || defined(HAVE_GETRANDOM) || defined(_WIN32)
  if (!(state->bad_backends & ARES_RAND_OS)) {
    state->type = ARES_RAND_OS;
    return ARES_TRUE;
  }
#endif

#if defined(CARES_RANDOM_FILE)
  /* LCOV_EXCL_START: FallbackCode */
  if (!(state->bad_backends & ARES_RAND_FILE)) {
    state->type      = ARES_RAND_FILE;
    state->rand_file = fopen(CARES_RANDOM_FILE, "rb");
    if (state->rand_file) {
      setvbuf(state->rand_file, NULL, _IONBF, 0);
      return ARES_TRUE;
    }
  }
  /* LCOV_EXCL_STOP */

  /* Fall-Thru on failure to RC4 */
#endif

  /* LCOV_EXCL_START: FallbackCode */
  state->type = ARES_RAND_RC4;
  return ares_rc4_init(&state->rc4, state->cache);
  /* LCOV_EXCL_STOP */
}

ares_rand_state *ares_init_rand_state(void)
{
  ares_rand_state *state   = NULL;
  size_t           reserve = ARES_RAND_CACHE_SIZE;

  state = ares_malloc_zero(sizeof(*state));
  if (!state) {
    return NULL;
  }

  state->cache = ares_buf_create();
  if (state->cache == NULL) {
    ares_free(state); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;      /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Pre-reserve cache capacity so steady-state ares_rand_bytes() calls of up
   * to ARES_RAND_CACHE_SIZE bytes perform zero heap allocations. */
  if (ares_buf_append_start(state->cache, &reserve) == NULL) {
    ares_buf_destroy(state->cache); /* LCOV_EXCL_LINE: OutOfMemory */
    ares_free(state);               /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;                    /* LCOV_EXCL_LINE: OutOfMemory */
  }
  ares_buf_append_finish(state->cache, 0);

  if (!ares_init_rand_engine(state)) {
    ares_destroy_rand_state(state); /* LCOV_EXCL_LINE: UntestablePath */
    return NULL;                    /* LCOV_EXCL_LINE: UntestablePath */
  }

  return state;
}

static void ares_clear_rand_state(ares_rand_state *state)
{
  if (!state) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  switch (state->type) {
    case ARES_RAND_OS:
      break;
    /* LCOV_EXCL_START: FallbackCode */
    case ARES_RAND_FILE:
      if (state->rand_file != NULL) {
        fclose(state->rand_file);
        state->rand_file = NULL;
      }
      break;
    case ARES_RAND_RC4:
      /* Keep rc4.S allocated so ares_rand_state_reinit() can reseed in-place
       * with zero heap allocations and cannot fail on transient OOM. */
      state->rc4.i = 0;
      state->rc4.j = 0;
      break;
      /* LCOV_EXCL_STOP */
  }
}

void ares_rand_state_reinit(ares_rand_state *state)
{
  if (state == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  ares_clear_rand_state(state);
  ares_init_rand_engine(state);
}

void ares_destroy_rand_state(ares_rand_state *state)
{
  if (!state) {
    return;
  }

  ares_clear_rand_state(state);
  ares_rc4_destroy(&state->rc4);
  ares_buf_destroy(state->cache);
  ares_free(state);
}

static ares_bool_t ares_rand_bytes_fetch_buf(ares_rand_state *state,
                                             ares_buf_t *dest, size_t len)
{
  size_t remaining = len;

  while (remaining > 0) {
    size_t         req;
    unsigned char *ptr;

    switch (state->type) {
      case ARES_RAND_OS:
#ifdef _WIN32
        while (remaining > 0) {
          size_t chunk = remaining > 0x7FFFFFFFU ? 0x7FFFFFFFU : remaining;

          req = chunk;
          ptr = ares_buf_append_start(dest, &req);
          if (ptr == NULL) {
            return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
          }
          if (!RtlGenRandom(ptr, (ULONG)chunk)) {
            ares_buf_append_finish(dest, 0);
            state->bad_backends |= ARES_RAND_OS;
            break;
          }
          ares_buf_append_finish(dest, chunk);
          remaining -= chunk;
        }
        if (remaining == 0) {
          return ARES_TRUE;
        }
        break;
#elif defined(HAVE_ARC4RANDOM_BUF)
        req = remaining;
        ptr = ares_buf_append_start(dest, &req);
        if (ptr == NULL) {
          return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
        }
        arc4random_buf(ptr, remaining);
        ares_buf_append_finish(dest, remaining);
        return ARES_TRUE;
#elif defined(HAVE_GETRANDOM)
        while (remaining > 0) {
          size_t  chunk = remaining > 256 ? 256 : remaining;
          ssize_t rv;

          req = chunk;
          ptr = ares_buf_append_start(dest, &req);
          if (ptr == NULL) {
            return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
          }
          /* Once the entropy pool is initialized, getrandom() requests of <=
           * 256 bytes are not interrupted by signals, but it can block (and so
           * return EINTR) before then, so retry on EINTR.  Any other error,
           * such as EPERM from a seccomp filter or ENOSYS, means getrandom() is
           * unusable here, so fall back to the next backend.
           */
          rv = getrandom(ptr, chunk, 0);
          if (rv <= 0) {
            ares_buf_append_finish(dest, 0);
            if (rv < 0 && errno == EINTR) {
              continue; /* Retry on signal interruption */
            }
            /* We need to fall back to another backend */
            state->bad_backends |= ARES_RAND_OS;
            break;
          }

          ares_buf_append_finish(dest, (size_t)rv);
          remaining -= (size_t)rv;
        }
        if (remaining == 0) {
          return ARES_TRUE;
        }
        break;
#else
        /* Shouldn't be possible to be here */
        state->bad_backends |= ARES_RAND_OS;
        break;
#endif

        /* LCOV_EXCL_START: FallbackCode */

      case ARES_RAND_FILE:
        while (remaining > 0) {
          size_t rv;

          req = remaining;
          ptr = ares_buf_append_start(dest, &req);
          if (ptr == NULL) {
            return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
          }
          rv = fread(ptr, 1, remaining, state->rand_file);
          if (rv == 0) {
            ares_buf_append_finish(dest, 0);
            break; /* critical error, will reinit rand state */
          }

          ares_buf_append_finish(dest, rv);
          remaining -= rv;
        }
        if (remaining == 0) {
          return ARES_TRUE;
        }
        break;

      case ARES_RAND_RC4:
        /* If an earlier fallback to RC4 hit transient OOM before S was
         * allocated, retry lazily here so the RNG recovers once memory is
         * available again. */
        if (state->rc4.S == NULL) {
          ares_buf_t *scratch =
            (ares_buf_len(state->cache) == 0) ? state->cache : NULL;
          if (!ares_rc4_init(&state->rc4, scratch)) {
            return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
          }
        }
        if (!ares_rc4_prng(&state->rc4, dest, remaining)) {
          return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
        }
        return ARES_TRUE;

        /* LCOV_EXCL_STOP */
    }

    /* If we didn't return before we got here, that means we had a critical rand
     * failure and need to reinitialize */
    ares_rand_state_reinit(state); /* LCOV_EXCL_LINE: UntestablePath */
  }

  return ARES_TRUE;
}

void ares_rand_bytes(ares_rand_state *state, unsigned char *buf, size_t len)
{
  ares_buf_t *tmp;

  if (state == NULL || buf == NULL || len == 0) {
    return;
  }

  /* See if we need to refill the cache to serve the request, but if len is
   * excessive, we're not going to update our cache or serve from cache */
  if (len <= ARES_RAND_CACHE_SIZE) {
    if (len > ares_buf_len(state->cache)) {
      while (ares_buf_len(state->cache) < ARES_RAND_CACHE_SIZE) {
        size_t fetch_size = ARES_RAND_CACHE_SIZE - ares_buf_len(state->cache);

        ares_buf_reclaim(state->cache);
        if (!ares_rand_bytes_fetch_buf(state, state->cache, fetch_size)) {
          break; /* LCOV_EXCL_LINE: OutOfMemory */
        }
      }
    }

    if (len <= ares_buf_len(state->cache)) {
      ares_buf_fetch_bytes(state->cache, buf, len);
    }
    return;
  }

  /* Serve direct due to excess size of request */
  tmp = ares_buf_create();
  if (tmp == NULL) {
    return; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (ares_rand_bytes_fetch_buf(state, tmp, len)) {
    ares_buf_fetch_bytes(tmp, buf, len);
  }
  ares_buf_destroy(tmp);
}

unsigned short ares_generate_new_id(ares_rand_state *state)
{
  unsigned short r = 0;

  ares_rand_bytes(state, (unsigned char *)&r, sizeof(r));
  return r;
}
