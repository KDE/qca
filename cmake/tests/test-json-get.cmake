# SPDX-License-Identifier: BSD-3-Clause
cmake_minimum_required(VERSION 3.16)
include("${CMAKE_CURRENT_LIST_DIR}/../modules/JsonGet.cmake")
set(_fixture "${CMAKE_CURRENT_LIST_DIR}/json-get.json")

# Exercise the fallback on modern CI CMake as well. This tests the legacy code
# path, not the actual historical CMake executable.
if(TEST_LEGACY)
  set(CMAKE_VERSION 3.16)
endif()
if(TEST_MISSING)
  json_get(actual "${_fixture}" nested missing)
  return()
endif()

function(check expected)
  json_get(actual "${_fixture}" ${ARGN})
  if(NOT actual STREQUAL expected)
    message(FATAL_ERROR "${ARGN}: expected '${expected}', got '${actual}'")
  endif()
endfunction()
check("x;y" nested a.b)
check(OFF nested array 0)
check("" nested array 1)
check(42 nested array 2)
check("А" nested unicode)
