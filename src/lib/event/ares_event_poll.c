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
#include "ares_event.h"

#if defined(HAVE_POLL) && defined(CARES_THREADS)

#  ifdef HAVE_POLL_H
#    include <poll.h>
#  endif

typedef struct {
  ares_array_t *fds;
  ares_array_t *pollfds;
} ares_evsys_poll_t;

static void ares_evsys_poll_destroy(ares_event_thread_t *e)
{
  ares_evsys_poll_t *ep = NULL;

  if (e == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ep = e->ev_sys_data;
  if (ep == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ares_array_destroy(ep->fds);
  ares_array_destroy(ep->pollfds);
  ares_free(ep);
  e->ev_sys_data = NULL;
}

static ares_bool_t ares_evsys_poll_init(ares_event_thread_t *e)
{
  ares_evsys_poll_t *ep = NULL;

  ep = ares_malloc_zero(sizeof(*ep));
  if (ep == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  e->ev_sys_data = ep;

  ep->fds = ares_array_create(sizeof(ares_socket_t), NULL);
  if (ep->fds == NULL) {
    ares_evsys_poll_destroy(e); /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_FALSE;          /* LCOV_EXCL_LINE: OutOfMemory */
  }

  ep->pollfds = ares_array_create(sizeof(struct pollfd), NULL);
  if (ep->pollfds == NULL) {
    ares_evsys_poll_destroy(e); /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_FALSE;          /* LCOV_EXCL_LINE: OutOfMemory */
  }

  e->ev_signal = ares_pipeevent_create(e);
  if (e->ev_signal == NULL) {
    ares_evsys_poll_destroy(e); /* LCOV_EXCL_LINE: UntestablePath */
    return ARES_FALSE;          /* LCOV_EXCL_LINE: UntestablePath */
  }
  return ARES_TRUE;
}

static ares_bool_t ares_evsys_poll_event_add(ares_event_t *event)
{
  (void)event;
  return ARES_TRUE;
}

static void ares_evsys_poll_event_del(ares_event_t *event)
{
  (void)event;
}

static void ares_evsys_poll_event_mod(ares_event_t      *event,
                                      ares_event_flags_t new_flags)
{
  (void)event;
  (void)new_flags;
}

static size_t ares_evsys_poll_wait(ares_event_thread_t *e,
                                   unsigned long        timeout_ms)
{
  ares_evsys_poll_t *ep      = e->ev_sys_data;
  size_t             num_fds = 0;
  struct pollfd     *pollfd  = NULL;
  int                rv;
  size_t             cnt = 0;
  size_t             i;

  if (ep == NULL || ep->fds == NULL || ep->pollfds == NULL) {
    return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  ares_array_clear(ep->pollfds);

  /* The wake handle is always registered, so a failure or empty list means we
   * cannot safely wait without a handle to wake us. Return to try again. */
  if (ares_htable_asvp_keys(e->ev_sock_handles, ep->fds) != ARES_SUCCESS) {
    return 0; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  num_fds = ares_array_len(ep->fds);
  if (num_fds == 0) {
    return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (ares_array_set_size(ep->pollfds, num_fds) != ARES_SUCCESS) {
    return 0; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < num_fds; i++) {
    const ares_socket_t *fdp = ares_array_at_const(ep->fds, i);
    const ares_event_t  *ev;
    void                *ptr = NULL;
    struct pollfd       *pfd;

    if (fdp == NULL) {
      break; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    ev = ares_htable_asvp_get_direct(e->ev_sock_handles, *fdp);
    if (ev == NULL) {
      continue; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (ares_array_insert_last(&ptr, ep->pollfds) != ARES_SUCCESS) {
      return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    pfd     = ptr;
    pfd->fd = ev->fd;
    if (ev->flags & ARES_EVENT_FLAG_READ) {
      pfd->events |= POLLIN;
    }
    if (ev->flags & ARES_EVENT_FLAG_WRITE) {
      pfd->events |= POLLOUT;
    }
  }

  pollfd  = ares_array_first(ep->pollfds);
  num_fds = ares_array_len(ep->pollfds);
  if (num_fds == 0) {
    return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* No INT_MAX clamp on purpose: exceeding it needs a single ~24.8 day wait,
   * and a negative value just waits for the next event, which is harmless. */
  rv = poll(pollfd, (nfds_t)num_fds, (timeout_ms == 0) ? -1 : (int)timeout_ms);
  if (rv <= 0) {
    return 0;
  }

  for (i = 0; i < num_fds; i++) {
    const struct pollfd *pfd = ares_array_at_const(ep->pollfds, i);
    ares_event_t        *ev;
    ares_event_flags_t   flags = 0;

    if (pfd == NULL) {
      break; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (pfd->revents == 0) {
      continue;
    }

    cnt++;

    ev = ares_htable_asvp_get_direct(e->ev_sock_handles, pfd->fd);
    if (ev == NULL || ev->cb == NULL) {
      continue; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (pfd->revents & (POLLERR | POLLHUP | POLLIN)) {
      flags |= ARES_EVENT_FLAG_READ;
    }

    if (pfd->revents & POLLOUT) {
      flags |= ARES_EVENT_FLAG_WRITE;
    }

    ev->cb(e, pfd->fd, ev->data, flags);
  }

  return cnt;
}

const ares_event_sys_t ares_evsys_poll = { "poll",
                                           ares_evsys_poll_init,
                                           ares_evsys_poll_destroy,
                                           ares_evsys_poll_event_add, /* NoOp */
                                           ares_evsys_poll_event_del, /* NoOp */
                                           ares_evsys_poll_event_mod, /* NoOp */
                                           ares_evsys_poll_wait };

#endif
