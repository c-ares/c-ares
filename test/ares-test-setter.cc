/* MIT License

 * Copyright (c) The c-ares project and its contributors
 *
 * SPDX-License-Identifier: MIT
 */
/* Setter race: public setters must lock the channel on entry (docs/ares_threadsafety.3).
 * One thread drives queries and process calls while another thread sets the
 * socket-create, socket-configure, pending-write, query-enqueue and
 * server-state callbacks. Without the lock, ThreadSanitizer reports a data race
 * and the test binary exits non-zero. Without a sanitizer this only checks that
 * the calls complete. */
#include "ares.h"
#include <gtest/gtest.h>
#include <chrono>
#include <thread>
#include <cstring>

namespace {

void NoopHost(void *, int, int, struct hostent *) {}

int SockCb(ares_socket_t, int, void *) { return 0; }
void EnqueueCb(void *) {}
void StateCb(const char *, ares_bool_t, int, void *) {}

void Driver(ares_channel_t *chan) {
  for (int i = 0; i < 400; i++) {
    ares_gethostbyname(chan, "setter.test", AF_INET, NoopHost, nullptr);
    for (int k = 0; k < 3; k++) {
      struct timeval tv = {0, 1000};
      struct timeval now;
      struct timeval *tvp = ares_timeout(chan, &tv, &now);
      if (tvp != nullptr) {
        std::this_thread::sleep_for(std::chrono::seconds(tvp->tv_sec) +
                                    std::chrono::microseconds(tvp->tv_usec));
      }
      ares_process_fd(chan, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
    }
  }
}

void Setter(ares_channel_t *chan) {
  for (intptr_t i = 0; i < 400; i++) {
    ares_set_socket_callback(chan, SockCb, reinterpret_cast<void *>(i));
    ares_set_socket_configure_callback(chan, nullptr, reinterpret_cast<void *>(i));
    ares_set_pending_write_cb(chan, nullptr, reinterpret_cast<void *>(i));
    ares_set_query_enqueue_cb(chan, EnqueueCb, reinterpret_cast<void *>(i));
    ares_set_server_state_callback(chan, StateCb, reinterpret_cast<void *>(i));
  }
}

}  // namespace

TEST(Setter, CallbacksAgainstConcurrentQueries) {
  ares_channel_t *chan = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  opts.timeout = 5;
  opts.tries = 1;
  opts.flags = ARES_FLAG_NOCHECKRESP;
  ASSERT_EQ(ares_library_init(ARES_LIB_INIT_ALL), ARES_SUCCESS);
  ASSERT_EQ(ares_init_options(&chan, &opts, 0), ARES_SUCCESS);
  ares_set_servers_csv(chan, "127.0.0.1");

  std::thread driver(Driver, chan);
  std::thread setter(Setter, chan);
  driver.join();
  setter.join();
  ares_destroy(chan);
  ares_library_cleanup();
}
