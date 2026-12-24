# Copyright (C) 2008 Sun Microsystems, Inc.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; version 2 of the License.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA

IF(SKIP_TESTS)
  RETURN()
ENDIF()

IF(RUN_UNSTABLE_TESTS)
  ADD_DEFINITIONS(-DRUN_UNSTABLE_TESTS)
ENDIF()

ENABLE_TESTING()

IF(WIN32 AND DEFINED ENV{TRAVIS})
  SET(Python3_EXECUTABLE c:/python312/python.exe)
  SET(Python3_FOUND TRUE)
ELSE()
  # Always use highest version number
  set(Python3_FIND_STRATEGY VERSION)
  find_package (Python3 COMPONENTS Interpreter)
ENDIF()

INCLUDE_DIRECTORIES(${CC_SOURCE_DIR}/include
                    ${CC_BINARY_DIR}/include
                    ${CC_SOURCE_DIR}/unittest/mytap
                    ${CC_SOURCE_DIR}/unittest/libmariadb)
add_compile_definitions(LIBMARIADB)

IF($ENV{TRAVIS})
  add_compile_definitions(HAVE_TRAVIS=1)
ENDIF()

SET(API_TESTS "bulk1" "performance" "basic-t" "fetch" "charset" "logs" "cursor" "errors" "view" "ps" "ps_bugs" "sp" "result" "connection" "misc" "ps_new" "thread" "features-10_2" "rpl_api" "internal")
IF(WITH_DYNCOL)
  SET(API_TESTS ${API_TESTS} "dyncol")
ENDIF()

IF(NOT WIN32)
  SET(API_TESTS ${API_TESTS} "async")
ENDIF()

#exclude following tests from ctests, since we need to run them manually with different credentials
SET(MANUAL_TESTS "t_conc173" "conc336")
# Get finger print from server certificate
IF(WITH_SSL)
  IF(CERT_PATH AND NOT DEFINED ENV{TRAVIS})
    SET(API_TESTS ${API_TESTS} "ssl")
    IF(WIN32)
      STRING(REPLACE "\\" "\\\\" CERT_PATH ${CERT_PATH})
    ENDIF()
    add_compile_definitions(CERT_PATH="${CERT_PATH}")
  ENDIF()
ENDIF()

ADD_LIBRARY(ma_getopt ma_getopt.c)

IF(${Python3_FOUND})
  execute_process(COMMAND ${Python3_EXECUTABLE} -m pip show cryptography
                  RESULT_VARIABLE EXIT_CODE
                  OUTPUT_QUIET)
  if (${EXIT_CODE} EQUAL 0)
    SET(RUN_TLS 1)
  endif()
ENDIF()

IF(${RUN_TLS})
  CONFIGURE_FILE(${CC_SOURCE_DIR}/unittest/libmariadb/tls.c.in
                 ${CC_BINARY_DIR}/unittest/libmariadb/tls.c)

  ADD_EXECUTABLE(tls ${CC_BINARY_DIR}/unittest/libmariadb/tls.c)
  TARGET_LINK_LIBRARIES(tls cctap ma_getopt mariadbclient)
  ADD_TEST(tls ${EXECUTABLE_OUTPUT_PATH}/tls)
ENDIF()

IF(Python3_FOUND AND NOT IS_SUBPROJECT AND NOT PLUGIN_parsec_TYPE)
  SET(PKG_LICENSE_ARGS
      --source-dir ${CC_SOURCE_DIR}
      --build-dir ${CC_BINARY_DIR}
      --cmake ${CMAKE_COMMAND})
  IF(CMAKE_CPACK_COMMAND)
    LIST(APPEND PKG_LICENSE_ARGS --cpack ${CMAKE_CPACK_COMMAND})
  ENDIF()
  IF(CMAKE_CONFIGURATION_TYPES)
    LIST(APPEND PKG_LICENSE_ARGS --config $<CONFIG>)
  ENDIF()
  ADD_TEST(NAME package_license
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/package_license.py
                   ${PKG_LICENSE_ARGS})
  SET_TESTS_PROPERTIES(package_license PROPERTIES TIMEOUT 120 LABELS "offline;packaging;license")
ENDIF()

IF(PLUGIN_tidb_sm3_password_TYPE)
  ADD_EXECUTABLE(sm3_digest_test sm3_digest_test.c)
  IF(WITH_SSL STREQUAL "OPENSSL")
    TARGET_LINK_LIBRARIES(sm3_digest_test ${SSL_LIBRARIES})
  ENDIF()
  ADD_TEST(NAME auth_sm3_digest COMMAND $<TARGET_FILE:sm3_digest_test>)
  SET_TESTS_PROPERTIES(auth_sm3_digest PROPERTIES TIMEOUT 30 LABELS "offline;auth;sm3")

  IF(Python3_FOUND AND WITH_SSL)
    SET(SM3_CRYPTO_OK ${RUN_TLS})
    IF(NOT SM3_CRYPTO_OK)
      execute_process(COMMAND ${Python3_EXECUTABLE} -c "import cryptography"
                      RESULT_VARIABLE SM3_CRYPTO_RC
                      OUTPUT_QUIET
                      ERROR_QUIET)
      IF(SM3_CRYPTO_RC EQUAL 0)
        SET(SM3_CRYPTO_OK 1)
      ENDIF()
    ENDIF()
    IF(SM3_CRYPTO_OK)
      ADD_EXECUTABLE(sm3_protocol_client sm3_protocol_client.c)
      TARGET_LINK_LIBRARIES(sm3_protocol_client mariadbclient)
      SET(SM3_PLUGIN_DIR ${CC_BINARY_DIR})
      SET(SM3_TEST_OPTIONS)
      IF(TARGET tidb_sm3_password)
        ADD_DEPENDENCIES(sm3_protocol_client tidb_sm3_password)
        SET(SM3_PLUGIN_DIR $<TARGET_FILE_DIR:tidb_sm3_password>)
        LIST(APPEND SM3_TEST_OPTIONS --dynamic)
      ENDIF()
      IF(WITH_SSL STREQUAL "OPENSSL" AND OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0")
        LIST(APPEND SM3_TEST_OPTIONS --openssl3)
      ENDIF()
      ADD_TEST(NAME auth_sm3
               COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/sm3_protocol.py
                       --client $<TARGET_FILE:sm3_protocol_client>
                       --plugin-dir ${SM3_PLUGIN_DIR} ${SM3_TEST_OPTIONS})
      SET_TESTS_PROPERTIES(auth_sm3 PROPERTIES TIMEOUT 180 LABELS "offline;auth;sm3")
    ENDIF()
  ENDIF()
ENDIF()

FOREACH(API_TEST ${API_TESTS})
  IF (NOT TARGET ${API_TEST})
    ADD_EXECUTABLE(${API_TEST} ${API_TEST}.c)
  ENDIF()
  TARGET_LINK_LIBRARIES(${API_TEST} cctap ma_getopt mariadbclient)
  ADD_TEST(${API_TEST} ${EXECUTABLE_OUTPUT_PATH}/${API_TEST})
  IF(${API_TEST} STREQUAL "cursor" OR ${API_TEST} STREQUAL "ps_new")
    SET_TESTS_PROPERTIES(${API_TEST} PROPERTIES TIMEOUT 360)
  ELSE()
    SET_TESTS_PROPERTIES(${API_TEST} PROPERTIES TIMEOUT 180)
  ENDIF()
ENDFOREACH(API_TEST)


FOREACH(API_TEST ${MANUAL_TESTS})
  ADD_EXECUTABLE(${API_TEST} ${API_TEST}.c)
  TARGET_LINK_LIBRARIES(${API_TEST} cctap ma_getopt mariadbclient)
ENDFOREACH()

SET(ADDITIONAL_FILES "tls_server.py" "certs/server-cert.pem"
                     "certs/server-cert.crl" "certs/server-key.pem" "certs/cacert.pem")
FOREACH(FILE ${ADDITIONAL_FILES})
  CONFIGURE_FILE(${CC_SOURCE_DIR}/unittest/libmariadb/${FILE}
                 ${CC_BINARY_DIR}/unittest/libmariadb/${FILE}
                 COPYONLY)
ENDFOREACH()
