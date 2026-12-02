# The private sources are checked in; configure never runs an import tool.
function(qca_configure_botan3 target)
  set(snapshot "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/upstream")
  set(manifest_file "${snapshot}/manifest.json")
  include(JsonGet)
  json_get(expected_commit "${PROJECT_SOURCE_DIR}/dependencies.lock.json" botan_arithmetic commit)
  json_get(commit "${manifest_file}" commit)
  if(NOT commit STREQUAL expected_commit)
    message(FATAL_ERROR "Vendored Botan does not match dependencies.lock.json")
  endif()

  # A source manifest, rather than a glob, defines the translation units.
  # Do not enforce hashes during normal builds: distributions may patch
  # source files. The maintainer import --check verifies upstream provenance.
  file(READ "${manifest_file}" manifest)
  string(JSON count LENGTH "${manifest}" sources)
  if(count LESS 1)
    message(FATAL_ERROR "Empty Botan source manifest")
  endif()
  math(EXPR last "${count} - 1")
  set(sources)
  foreach(index RANGE 0 ${last})
    string(JSON rel GET "${manifest}" sources ${index})
    if(IS_ABSOLUTE "${rel}" OR rel MATCHES "(^|/)\\.\\.(/|$)" OR NOT rel MATCHES "^src/.*\\.cpp$")
      message(FATAL_ERROR "Invalid Botan source path: ${rel}")
    endif()
    if(NOT EXISTS "${snapshot}/${rel}")
      message(FATAL_ERROR "Missing vendored Botan source: ${rel}")
    endif()
    list(APPEND sources "${snapshot}/${rel}")
  endforeach()
  message(STATUS "Vendored Botan 3 arithmetic: ${count} upstream units")

  target_sources(${target} PRIVATE ${sources}
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/allocator_adapter.cpp")
  target_include_directories(${target} PRIVATE
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/config"
    "${snapshot}/include/public"
    "${snapshot}/include/internal")
  # The embedded sources are Botan's own implementation, not API consumers.
  target_compile_definitions(${target} PRIVATE
    BOTAN_IS_BEING_BUILT Botan=QcaEmbeddedBotan BOTAN_DLL=)
  set_property(TARGET ${target} PROPERTY CXX_STANDARD 20)
  set_property(TARGET ${target} PROPERTY CXX_STANDARD_REQUIRED ON)

  # Keep unused imported routines out of the shared library without editing
  # upstream functions. Static consumers control dead stripping at final link.
  if(MSVC)
    target_compile_options(${target} PRIVATE /Zc:preprocessor /bigobj /Gy /Gw)
    if(BUILD_SHARED_LIBS)
      target_link_options(${target} PRIVATE "$<$<NOT:$<CONFIG:Debug>>:/OPT:REF>")
    endif()
  elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(${target} PRIVATE -ffunction-sections -fdata-sections)
    if(BUILD_SHARED_LIBS)
      if(APPLE)
        target_link_options(${target} PRIVATE -Wl,-dead_strip)
      else()
        target_link_options(${target} PRIVATE -Wl,--gc-sections)
      endif()
    endif()
  endif()
  if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(${target} PRIVATE Threads::Threads)
  endif()
endfunction()
