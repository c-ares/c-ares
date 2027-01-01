#!/bin/sh
# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
set -e -x

OS=`uname -s || true`
CIDIR=$(cd "$(dirname "$0")" && pwd)

if [ "$OS" = "Linux" ]; then
    # Make distribution tarball.  Configure out-of-tree so the source tree is
    # not left with autotools-generated headers (src/lib/ares_config.h,
    # include/ares_build.h) that later in-tree CMake builds would pick up via
    # #include "ares_config.h" instead of their own generated config.
    autoreconf -fi
    rm -rf distbld
    mkdir distbld
    cd distbld
    ../configure
    make dist VERSION=99.98.97
    # Extract distribution tarball for building
    tar xvf c-ares-99.98.97.tar.gz
    cd c-ares-99.98.97
    # Build autotools
    mkdir build-autotools
    cd build-autotools
    ../configure --disable-symbol-hiding --enable-expose-statics --enable-maintainer-mode --enable-debug
    make
    cd test
    TEST_DEBUGGER=none "${CIDIR}/arestest.sh" -4 -v $TEST_FILTER
    cd ../..
    # Build CMake
    mkdir build-cmake
    cd build-cmake
    cmake -DCMAKE_BUILD_TYPE=DEBUG -DCARES_STATIC=ON -DCARES_STATIC_PIC=ON -DCARES_BUILD_TESTS=ON ..
    make
    cd bin
    TEST_DEBUGGER=none "${CIDIR}/arestest.sh" -4 -v $TEST_FILTER
    cd ../..
fi
