#!/bin/sh
# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
set -e -x

OS=""
if [ "$TRAVIS_OS_NAME" != "" ]; then
    OS="$TRAVIS_OS_NAME"
elif [ "$CIRRUS_OS" != "" ]; then
    OS="$CIRRUS_OS"
fi

if [ "$DIST" = "iOS" ] ; then
   XCODE_PATH=`xcode-select -print-path`
   SYSROOT="${XCODE_PATH}/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk/"
fi

if [ "$BUILD_TYPE" = "autotools" -o "$BUILD_TYPE" = "coverage" ]; then
    autoreconf -fi
    rm -rf atoolsbld
    mkdir atoolsbld
    cd atoolsbld
    if [ "$DIST" = "iOS" ] ; then
        export CFLAGS="${CFLAGS} -isysroot ${SYSROOT}"
        export CXXFLAGS="${CXXFLAGS} -isysroot ${SYSROOT}"
        export LDFLAGS="${LDFLAGS} -isysroot ${SYSROOT}"
    fi
    export CFLAGS="${CFLAGS} -O0 -g"
    export CXXFLAGS="${CXXFLAGS} -O0 -g"
    if [ "$DIST" != "Windows" ] ; then
        CONFIG_OPTS="${CONFIG_OPTS} --disable-symbol-hiding"
    fi
    $SCAN_WRAP ../configure --enable-maintainer-mode $CONFIG_OPTS
    # Every platform building autotools here uses GNU make, which takes -j.
    NCPU=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo "${NUMBER_OF_PROCESSORS:-1}")
    case "$NCPU" in
        ''|*[!0-9]*|0) NCPU=1 ;;
    esac
    $SCAN_WRAP make -j"$NCPU"
    cd ..
else
    # Use cmake for everything else

    # An in-tree autotools configure leaves generated headers in the source
    # tree which take precedence over the CMake-generated ones (ares_setup.h
    # uses #include "ares_config.h"), silently building with the wrong config.
    for f in src/lib/ares_config.h include/ares_build.h ; do
        if [ -f "$f" ] ; then
            echo "ERROR: $f exists in the source tree (left by an in-tree ./configure); run 'make distclean' or remove it before a CMake build" >&2
            exit 1
        fi
    done

    rm -rf cmakebld
    mkdir cmakebld
    cd cmakebld
    if [ "$DIST" = "iOS" ] ; then
        CMAKE_FLAGS="${CMAKE_FLAGS}"
    fi
    $SCAN_WRAP cmake ${CMAKE_FLAGS} ${CMAKE_TEST_FLAGS} ..
    $SCAN_WRAP cmake --build .
    cd ..
fi
