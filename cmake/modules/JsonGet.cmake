# SPDX-License-Identifier: BSD-3-Clause
include_guard(GLOBAL)

# json_get(<output> <file> [<key-or-index> ...])
# Register the file as a configure dependency and fail on missing/invalid values.
# Strings are returned unquoted; booleans and null follow CMake's JSON GET API.
function(json_get output file)
  get_filename_component(_file "${file}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_file}")
  file(READ "${_file}" _json)
  string(JSON _value ERROR_VARIABLE _error GET "${_json}" ${ARGN})
  if(NOT _error STREQUAL "NOTFOUND")
    message(FATAL_ERROR "${_file}: ${ARGN}: ${_error}")
  endif()
  set(${output} "${_value}" PARENT_SCOPE)
endfunction()
