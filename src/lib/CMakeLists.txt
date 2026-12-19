# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT

# Transform Makefile.inc
transform_makefile_inc("Makefile.inc" "${PROJECT_BINARY_DIR}/src/lib/Makefile.inc.cmake")
include(${PROJECT_BINARY_DIR}/src/lib/Makefile.inc.cmake)

# Safe Buffers: library sources must do no pointer arithmetic and no indexing
# through raw pointers; all buffer access goes through ares_buf and the other
# internal containers (see "Internal library" in AGENTS.md).  clang's
# -Wunsafe-buffer-usage holds every library source to that, as an error with
# CARES_WERROR, except the files below.  They still need raw buffer access.
# A file should only be on this list until it is converted to ares_buf; then
# remove it.  Do not add new files to it.
SET (CARES_UNSAFE_BUFFERS_SOURCES
	ares_addrinfo2hostent.c
	ares_addrinfo_localhost.c
	ares_android.c
	ares_conn.c
	ares_cookie.c
	ares_data.c
	ares_destroy.c
	ares_free_hostent.c
	ares_getaddrinfo.c
	ares_gethostbyaddr.c
	ares_gethostbyname.c
	ares_getnameinfo.c
	ares_init.c
	ares_library_init.c
	ares_metrics.c
	ares_options.c
	ares_process.c
	ares_qcache.c
	ares_search.c
	ares_send.c
	ares_set_socket_functions.c
	ares_sortaddrinfo.c
	ares_sysconfig.c
	ares_sysconfig_files.c
	ares_sysconfig_mac.c
	ares_sysconfig_pase.c
	ares_sysconfig_win.c
	ares_update_servers.c
	dsa/ares_array.c
	dsa/ares_htable.c
	dsa/ares_htable_asvp.c
	dsa/ares_htable_dict.c
	dsa/ares_slist.c
	event/ares_event_configchg.c
	event/ares_event_epoll.c
	event/ares_event_kqueue.c
	event/ares_event_poll.c
	event/ares_event_select.c
	event/ares_event_wake_pipe.c
	event/ares_event_win32.c
	inet_net_pton.c
	inet_ntop.c
	legacy/ares_fds.c
	legacy/ares_getsock.c
	legacy/ares_parse_ns_reply.c
	legacy/ares_parse_ptr_reply.c
	record/ares_dns_mapping.c
	record/ares_dns_name.c
	record/ares_dns_record.c
	record/ares_dns_write.c
	str/ares_buf.c
	str/ares_punycode.c
	str/ares_str.c
	str/ares_strsplit.c
	util/ares_iface_ips.c
	util/ares_math.c
	util/ares_rand.c
	util/ares_uri.c
)
CHECK_C_COMPILER_FLAG (-Wunsafe-buffer-usage HAVE_WUNSAFE_BUFFER_USAGE)
IF (HAVE_WUNSAFE_BUFFER_USAGE)
	# CMake 3.5 has no way to remove a flag from a single source, so set it on
	# each source that is not on the list instead of on the target.
	FOREACH (SRC ${CSOURCES})
		LIST (FIND CARES_UNSAFE_BUFFERS_SOURCES "${SRC}" SRC_INDEX)
		IF (SRC_INDEX EQUAL -1)
			SET_SOURCE_FILES_PROPERTIES ("${SRC}" PROPERTIES COMPILE_FLAGS -Wunsafe-buffer-usage)
		ENDIF ()
	ENDFOREACH ()
ENDIF ()

# Write ares_config.h configuration file.  This is used only for the build.
CONFIGURE_FILE (ares_config.h.cmake ${PROJECT_BINARY_DIR}/ares_config.h)

# Build the dynamic/shared library
IF (CARES_SHARED)
	ADD_LIBRARY (${PROJECT_NAME} SHARED ${CSOURCES})

	# Include resource file in windows builds for versioned DLLs
	IF (WIN32)
		TARGET_SOURCES (${PROJECT_NAME} PRIVATE cares.rc)
		
		# Check for use of llvm-rc (implies clang is being used). We need to set the
		# compile flags to use the correct codepage for the resource compiler.
		# This is needed for the copyright symbol to be encoded correctly.
		# The default codepage is 1252 (Windows Latin-1) but llvm-rc defaults to UTF-8.
		if (CMAKE_RC_COMPILER MATCHES "llvm-rc")
			set_source_files_properties(cares.rc PROPERTIES COMPILE_FLAGS "/C 1252")
		endif()
	ENDIF()

	# Convert CARES_LIB_VERSIONINFO libtool version format into VERSION and SOVERSION
	# Convert from ":" separated into CMake list format using ";"
	STRING (REPLACE ":" ";" CARES_LIB_VERSIONINFO ${CARES_LIB_VERSIONINFO})
	LIST (GET CARES_LIB_VERSIONINFO 0 CARES_LIB_VERSION_CURRENT)
	LIST (GET CARES_LIB_VERSIONINFO 1 CARES_LIB_VERSION_REVISION)
	LIST (GET CARES_LIB_VERSIONINFO 2 CARES_LIB_VERSION_AGE)
	MATH (EXPR CARES_LIB_VERSION_MAJOR "${CARES_LIB_VERSION_CURRENT} - ${CARES_LIB_VERSION_AGE}")
	SET  (CARES_LIB_VERSION_MINOR "${CARES_LIB_VERSION_AGE}")
	SET  (CARES_LIB_VERSION_RELEASE "${CARES_LIB_VERSION_REVISION}")

	SET_TARGET_PROPERTIES (${PROJECT_NAME} PROPERTIES
		EXPORT_NAME                  cares
		OUTPUT_NAME                  cares
		COMPILE_PDB_NAME             cares
		SOVERSION                    ${CARES_LIB_VERSION_MAJOR}
		VERSION                      "${CARES_LIB_VERSION_MAJOR}.${CARES_LIB_VERSION_MINOR}.${CARES_LIB_VERSION_RELEASE}"
		C_STANDARD                   90
	)

	IF (ANDROID)
		SET_TARGET_PROPERTIES (${PROJECT_NAME} PROPERTIES C_STANDARD 99)
	ENDIF ()

	IF (CARES_SYMBOL_HIDING)
		SET_TARGET_PROPERTIES (${PROJECT_NAME} PROPERTIES
			C_VISIBILITY_PRESET hidden
			VISIBILITY_INLINES_HIDDEN YES
		)
	ENDIF ()

	TARGET_INCLUDE_DIRECTORIES (${PROJECT_NAME}
		PUBLIC "$<BUILD_INTERFACE:${PROJECT_BINARY_DIR}>"
		       "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>"
		       "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
		       "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
		PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
		        "${CMAKE_CURRENT_SOURCE_DIR}/include"
	)

	TARGET_COMPILE_DEFINITIONS (${PROJECT_NAME} PRIVATE HAVE_CONFIG_H=1 CARES_BUILDING_LIBRARY)

	cares_set_werror (${PROJECT_NAME})

	TARGET_LINK_LIBRARIES (${PROJECT_NAME}
		PUBLIC ${CARES_DEPENDENT_LIBS}
		PRIVATE ${CMAKE_THREAD_LIBS_INIT}
	)

	IF (CARES_INSTALL)
		INSTALL (TARGETS ${PROJECT_NAME}
			EXPORT ${PROJECT_NAME}-targets
			COMPONENT Library
			${TARGETS_INST_DEST}
		)
		IF (MSVC)
			INSTALL(FILES $<TARGET_PDB_FILE:${PROJECT_NAME}>
			        DESTINATION ${CMAKE_INSTALL_BINDIR}
				COMPONENT Library
				OPTIONAL
			)
		ENDIF ()
	ENDIF ()
	SET (STATIC_SUFFIX "_static")

	# For chain building: add alias targets that look like import libs that would be returned by find_package(c-ares).
	ADD_LIBRARY (${PROJECT_NAME}::cares_shared ALIAS ${PROJECT_NAME})
	ADD_LIBRARY (${PROJECT_NAME}::cares        ALIAS ${PROJECT_NAME})
ENDIF ()

# Build the static library
IF (CARES_STATIC)
	SET (LIBNAME ${PROJECT_NAME}${STATIC_SUFFIX})

	ADD_LIBRARY (${LIBNAME} STATIC ${CSOURCES})

	SET_TARGET_PROPERTIES (${LIBNAME} PROPERTIES
		EXPORT_NAME                  cares${STATIC_SUFFIX}
		COMPILE_PDB_NAME             cares${STATIC_SUFFIX}
		C_STANDARD                   90
	)

	# On Windows, the output name should have a static suffix since otherwise
	# we would have conflicting output names (libcares.lib) for the link
	# library.
	# However on Unix-like systems, we typically have something like
	# libcares.so  for shared libraries  and libcares.a for static
	# libraries, so these don't conflict.
	# This behavior better emulates what happens with autotools builds
	IF (WIN32)
		SET_TARGET_PROPERTIES(${LIBNAME} PROPERTIES OUTPUT_NAME cares${STATIC_SUFFIX})
	ELSE ()
		SET_TARGET_PROPERTIES(${LIBNAME} PROPERTIES OUTPUT_NAME cares)
	ENDIF()

	IF (ANDROID)
		SET_TARGET_PROPERTIES (${LIBNAME} PROPERTIES C_STANDARD 99)
	ENDIF ()

	IF (CARES_STATIC_PIC)
		SET_TARGET_PROPERTIES (${LIBNAME} PROPERTIES POSITION_INDEPENDENT_CODE True)
	ENDIF ()

	TARGET_INCLUDE_DIRECTORIES (${LIBNAME}
		PUBLIC "$<BUILD_INTERFACE:${PROJECT_BINARY_DIR}>"
		       "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>"
		       "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
		       "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
		PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
		        "${CMAKE_CURRENT_SOURCE_DIR}/include"
	)

	TARGET_COMPILE_DEFINITIONS (${LIBNAME} PRIVATE HAVE_CONFIG_H=1 CARES_BUILDING_LIBRARY)

	cares_set_werror (${LIBNAME})

	# Only matters on Windows
	IF (WIN32 OR CYGWIN)
		TARGET_COMPILE_DEFINITIONS (${LIBNAME} PUBLIC CARES_STATICLIB)
	ENDIF()

	TARGET_LINK_LIBRARIES (${LIBNAME} PUBLIC ${CARES_DEPENDENT_LIBS})
	IF (CARES_INSTALL)
		INSTALL (TARGETS ${LIBNAME} EXPORT ${PROJECT_NAME}-targets COMPONENT Devel
			${TARGETS_INST_DEST}
		)
	ENDIF ()

	# For chain building: add alias targets that look like import libs that would be returned by find_package(c-ares).
	ADD_LIBRARY (${PROJECT_NAME}::cares_static ALIAS ${LIBNAME})
	IF (NOT TARGET ${PROJECT_NAME}::cares)
		# Only use static for the generic alias if shared lib wasn't built.
		ADD_LIBRARY (${PROJECT_NAME}::cares ALIAS ${LIBNAME})
	ENDIF ()
ENDIF ()

IF (CARES_MSVC_CFG AND CMAKE_C_COMPILER_ID STREQUAL "MSVC" AND NOT MSVC_VERSION LESS 1900)
	# Leave Debug and custom configurations under the caller's control.
	FOREACH (config Release RelWithDebInfo MinSizeRel)
		SET (cfg_compile_flag "$<$<AND:$<CONFIG:${config}>,$<COMPILE_LANGUAGE:C>>:/guard:cf>")
		IF (CARES_SHARED)
			TARGET_COMPILE_OPTIONS (${PROJECT_NAME} PRIVATE "${cfg_compile_flag}")
			STRING (TOUPPER "${config}" config_upper)
			SET_PROPERTY (TARGET ${PROJECT_NAME} APPEND_STRING
				PROPERTY LINK_FLAGS_${config_upper} " /GUARD:CF")
		ENDIF ()
		IF (CARES_STATIC)
			TARGET_COMPILE_OPTIONS (${LIBNAME} PRIVATE "${cfg_compile_flag}")
		ENDIF ()
	ENDFOREACH ()
ENDIF ()




