# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT

enable_language(CXX)

# Get rid of: warning C4530: C++ exception handler used, but unwind semantics are not enabled. Specify /EHsc
# /utf-8: test sources contain UTF-8 string literals (punycode/IDNA vectors);
# without it MSVC interprets them in the system ANSI codepage, mangling them
# on DBCS locales (e.g. cp932/cp936/cp949).
IF (MSVC)
  SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /EHsc /utf-8")
ENDIF ()

find_package(Threads)
find_package(GTest REQUIRED)

IF (CMAKE_VERSION VERSION_LESS "3.23.0")
  Message("GoogleTest found, cmake version too old to verify GMock, look for errors...")
ELSE ()
  IF (NOT TARGET GTest::gmock)
    Message(FATAL_ERROR "GoogleTest found but the GMock component was not found")
  ENDIF()
ENDIF()

# create target to access and use internal cares library
add_library(caresinternal INTERFACE)
target_compile_definitions(caresinternal INTERFACE HAVE_CONFIG_H=1)

target_include_directories(caresinternal
   INTERFACE "${PROJECT_BINARY_DIR}"
             "${PROJECT_BINARY_DIR}/src/lib"
             "${PROJECT_SOURCE_DIR}"
             "${PROJECT_SOURCE_DIR}/src/lib"
             "${PROJECT_SOURCE_DIR}/src/lib/include"
             "${PROJECT_SOURCE_DIR}/include"
)

IF (CARES_STATIC)
  target_link_libraries(caresinternal INTERFACE ${PROJECT_NAME}::cares_static)
ELSE ()
  target_link_libraries(caresinternal INTERFACE ${PROJECT_NAME}::cares)
ENDIF ()

transform_makefile_inc("Makefile.inc" "${CMAKE_CURRENT_BINARY_DIR}/Makefile.inc.cmake")
include(${CMAKE_CURRENT_BINARY_DIR}/Makefile.inc.cmake)

add_executable(arestest ${TESTSOURCES} ${TESTHEADERS})
target_include_directories(arestest PRIVATE ${CMAKE_CURRENT_BINARY_DIR})

# The mock DoT server terminates TLS with the same crypto backend c-ares was
# built against, so the test binary links that backend directly in crypto
# builds.  The OpenSSL include directory must precede every other dependency's
# include directory: GTest's (and similar) imported targets carry generic
# prefixes such as /opt/homebrew/include, which may hold a different OpenSSL
# major version's headers than the one selected via OPENSSL_ROOT_DIR.  A
# target's own include directories are emitted before the usage requirements
# of the targets it links, so keep the explicit target_include_directories()
# even though OpenSSL::SSL also carries it, and link OpenSSL before GTest so
# the order holds even without it.
IF (CARES_CRYPTO_OPENSSL)
  target_include_directories(arestest PRIVATE "${OPENSSL_INCLUDE_DIR}")
  target_link_libraries(arestest PRIVATE OpenSSL::SSL OpenSSL::Crypto)
ENDIF ()

IF (CMAKE_VERSION VERSION_LESS "3.23.0")
  FIND_LIBRARY(LIBGMOCK NAMES gmock PATHS ${GTEST_ROOT} PATH_SUFFIXES lib)
  IF (LIBGMOCK-NOTFOUND)
    MESSAGE(FATAL_ERROR "Could not find Gmock")
  ENDIF ()
  target_link_libraries(arestest PRIVATE caresinternal GTest::GTest ${LIBGMOCK})
ELSE ()
  target_link_libraries(arestest PRIVATE caresinternal GTest::gmock)
ENDIF()
target_compile_features(arestest PRIVATE cxx_std_14)
target_compile_definitions(arestest PRIVATE CARES_NO_DEPRECATED)

IF (CARES_CRYPTO_SCHANNEL)
  target_link_libraries(arestest PRIVATE secur32 crypt32)
ENDIF ()

IF (CARES_BUILD_CONTAINER_TESTS)
  target_compile_definitions(arestest PRIVATE HAVE_USER_NAMESPACE HAVE_UTS_NAMESPACE)
ENDIF ()
# Avoid "fatal error C1041: cannot open program database" due to multiple
# targets trying to use the same PDB.  /FS does NOT resolve this issue.
set_target_properties(arestest PROPERTIES COMPILE_PDB_NAME arestest.pdb)

add_executable(aresfuzz ${FUZZSOURCES})
target_compile_definitions(aresfuzz PRIVATE CARES_NO_DEPRECATED)
target_link_libraries(aresfuzz PRIVATE caresinternal)
# Avoid "fatal error C1041: cannot open program database" due to multiple
# targets trying to use the same PDB.  /FS does NOT resolve this issue.
set_target_properties(aresfuzz PROPERTIES COMPILE_PDB_NAME aresfuzz.pdb)

add_executable(aresfuzzname ${FUZZNAMESOURCES})
target_compile_definitions(aresfuzzname PRIVATE CARES_NO_DEPRECATED)
target_link_libraries(aresfuzzname PRIVATE caresinternal)
# Avoid "fatal error C1041: cannot open program database" due to multiple
# targets trying to use the same PDB.  /FS does NOT resolve this issue.
set_target_properties(aresfuzzname PROPERTIES COMPILE_PDB_NAME aresfuzzname.pdb)

add_executable(aresfuzzresponse ${FUZZRESPONSESOURCES})
target_compile_definitions(aresfuzzresponse PRIVATE CARES_NO_DEPRECATED)
target_link_libraries(aresfuzzresponse PRIVATE caresinternal)
set_target_properties(aresfuzzresponse PROPERTIES COMPILE_PDB_NAME aresfuzzresponse.pdb)

add_executable(aresfuzzbuild ${FUZZBUILDSOURCES})
target_compile_definitions(aresfuzzbuild PRIVATE CARES_NO_DEPRECATED)
target_link_libraries(aresfuzzbuild PRIVATE caresinternal)
set_target_properties(aresfuzzbuild PROPERTIES COMPILE_PDB_NAME aresfuzzbuild.pdb)

add_executable(aresfuzzconfig ${FUZZCONFIGSOURCES})
target_compile_definitions(aresfuzzconfig PRIVATE CARES_NO_DEPRECATED)
target_link_libraries(aresfuzzconfig PRIVATE caresinternal)
set_target_properties(aresfuzzconfig PROPERTIES COMPILE_PDB_NAME aresfuzzconfig.pdb)

add_executable(dnsdump ${DUMPSOURCES})
target_compile_definitions(dnsdump PRIVATE CARES_NO_DEPRECATED)
target_compile_features(dnsdump PRIVATE cxx_std_14)
target_link_libraries(dnsdump PRIVATE caresinternal)
# Avoid "fatal error C1041: cannot open program database" due to multiple
# targets trying to use the same PDB.  /FS does NOT resolve this issue.
set_target_properties(dnsdump PROPERTIES COMPILE_PDB_NAME dnsdump.pdb)

add_executable(ares_queryloop ${LOOPSOURCES})
target_compile_definitions(ares_queryloop PRIVATE CARES_NO_DEPRECATED)
target_link_libraries(ares_queryloop PRIVATE caresinternal)
# Avoid "fatal error C1041: cannot open program database" due to multiple
# targets trying to use the same PDB.  /FS does NOT resolve this issue.
set_target_properties(ares_queryloop PROPERTIES COMPILE_PDB_NAME ares_queryloop.pdb)




# register tests

add_test(NAME arestest COMMAND $<TARGET_FILE:arestest>)

file(GLOB_RECURSE FUZZINPUT_FILES RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}/fuzzinput" "fuzzinput/*")
add_test(
  NAME aresfuzz
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/fuzzinput"
  COMMAND $<TARGET_FILE:aresfuzz> ${FUZZINPUT_FILES}
)

file(GLOB_RECURSE FUZZNAMES_FILES RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}/fuzznames" "fuzznames/*")
add_test(
  NAME aresfuzzname
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/fuzznames"
  COMMAND $<TARGET_FILE:aresfuzzname> ${FUZZNAMES_FILES}
)

file(GLOB_RECURSE FUZZRESPONSE_FILES RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}/fuzzresponse" "fuzzresponse/*")
add_test(
  NAME aresfuzzresponse
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/fuzzresponse"
  COMMAND $<TARGET_FILE:aresfuzzresponse> ${FUZZRESPONSE_FILES}
)

file(GLOB_RECURSE FUZZBUILD_FILES RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}/fuzzbuild" "fuzzbuild/*")
add_test(
  NAME aresfuzzbuild
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/fuzzbuild"
  COMMAND $<TARGET_FILE:aresfuzzbuild> ${FUZZBUILD_FILES}
)

# The config harness writes its resolv.conf/hosts files to the working
# directory, so run it from the build tree (never the source tree) and
# hand it absolute seed paths.
file(GLOB_RECURSE FUZZCONFIG_FILES "${CMAKE_CURRENT_SOURCE_DIR}/fuzzconfig/*")
add_test(
  NAME aresfuzzconfig
  WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
  COMMAND $<TARGET_FILE:aresfuzzconfig> ${FUZZCONFIG_FILES}
)
