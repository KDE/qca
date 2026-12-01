# SPDX-License-Identifier: BSD-3-Clause
include_guard(GLOBAL)
set_property(GLOBAL PROPERTY JSON_GET_SCRIPT "${CMAKE_CURRENT_LIST_DIR}/json_get.py")

# json_get(<output> <file> [<key-or-index> ...])
# Register the file as a configure dependency and fail on missing/invalid values.
# Strings are returned unquoted; booleans and null follow CMake's JSON GET API.
function(json_get output file)
  get_filename_component(_file "${file}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_file}")
  if(CMAKE_VERSION VERSION_LESS 3.19)
    # Legacy CMake has no JSON parser. Only this path requires host Python 3.
    find_package(Python3 3.7 REQUIRED COMPONENTS Interpreter)
    get_property(_script GLOBAL PROPERTY JSON_GET_SCRIPT)
    execute_process(COMMAND "${Python3_EXECUTABLE}" "${_script}" --cmake "${_file}" ${ARGN}
                    RESULT_VARIABLE _status OUTPUT_VARIABLE _value ERROR_VARIABLE _error)
    if(NOT "${_status}" STREQUAL "0")
      message(FATAL_ERROR "JSON read failed: ${_error}")
    endif()
  else()
    file(READ "${_file}" _json)
    string(JSON _value ERROR_VARIABLE _error GET "${_json}" ${ARGN})
    if(NOT _error STREQUAL "NOTFOUND")
      message(FATAL_ERROR "${_file}: ${ARGN}: ${_error}")
    endif()
  endif()
  set(${output} "${_value}" PARENT_SCOPE)
endfunction()
