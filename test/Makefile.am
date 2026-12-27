# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
AUTOMAKE_OPTIONS = foreign subdir-objects nostdinc 1.9.6

AM_CPPFLAGS += -I$(top_builddir)/include       \
               -I$(top_builddir)/src/lib       \
               -I$(top_srcdir)/include         \
               -I$(top_srcdir)/src/lib         \
               -I$(top_srcdir)/src/lib/include \
               -I$(top_srcdir)/test            \
               -I$(top_builddir)/test          \
               -I$(top_builddir) -DCARES_NO_DEPRECATED

AM_CXXFLAGS :=
AM_CXXFLAGS += $(PTHREAD_CFLAGS)
AM_CFLAGS   += $(PTHREAD_CFLAGS)

# Makefile.inc provides the various *SOURCES and *HEADERS defines
include Makefile.inc

TESTS = arestest fuzzcheck.sh

noinst_PROGRAMS = arestest aresfuzz aresfuzzname aresfuzzresponse aresfuzzbuild aresfuzzconfig dnsdump ares_queryloop
EXTRA_DIST = fuzzcheck.sh CMakeLists.txt Makefile.m32 Makefile.msvc README.md $(srcdir)/fuzzinput/* $(srcdir)/fuzznames/* $(srcdir)/fuzzresponse/* $(srcdir)/fuzzbuild/* $(srcdir)/fuzzconfig/*
arestest_SOURCES = $(TESTSOURCES) $(TESTHEADERS)

# Not interested in coverage of test code, but linking the test binary needs the coverage option.
# The mock DoT server drives a TLS server directly (e.g. OpenSSL), so the test
# binary needs the crypto backend's include/link flags in --enable-cares-crypto builds.
# They go ahead of gmock's (and the user's CPPFLAGS): gmock's flags may name a
# generic prefix (e.g. -I/usr/local/include) holding a different OpenSSL
# version's headers/libraries than the one configure selected.
arestest_CPPFLAGS = $(AM_CPPFLAGS) $(CARES_CRYPTO_CPPFLAGS)
arestest_CXXFLAGS = $(AM_CXXFLAGS) $(GMOCK_CFLAGS)
arestest_LDADD = $(CARES_CRYPTO_LIBS) $(GMOCK_LIBS) $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

aresfuzz_SOURCES = $(FUZZSOURCES)
aresfuzz_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

aresfuzzname_SOURCES = $(FUZZNAMESOURCES)
aresfuzzname_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

aresfuzzresponse_SOURCES = $(FUZZRESPONSESOURCES)
aresfuzzresponse_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

aresfuzzbuild_SOURCES = $(FUZZBUILDSOURCES)
aresfuzzbuild_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

aresfuzzconfig_SOURCES = $(FUZZCONFIGSOURCES)
aresfuzzconfig_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

dnsdump_SOURCES = $(DUMPSOURCES)
dnsdump_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

ares_queryloop_SOURCES = $(LOOPSOURCES)
ares_queryloop_LDADD = $(top_builddir)/src/lib/libcares.la $(PTHREAD_LIBS) $(CODE_COVERAGE_LIBS)

test: check
