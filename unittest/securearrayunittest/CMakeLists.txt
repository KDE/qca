ENABLE_TESTING()

set(securearrayunittest_bin_SRCS securearrayunittest.cpp)

add_executable( securearrayunittest ${securearrayunittest_bin_SRCS} )

target_include_directories(securearrayunittest PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_qca_test_libraries(securearrayunittest)

add_qca_test(securearrayunittest "SecureArray")

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  # Compile a private copy so linker wrapping needs no hooks in the shipped library.
  add_executable(securememoryfaulttest poolfaulttest.cpp ${PROJECT_SOURCE_DIR}/src/qca_securememory.cpp)
  target_include_directories(securememoryfaulttest PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(securememoryfaulttest PRIVATE Qt${QT_MAJOR_VERSION}::Core)
  target_link_options(securememoryfaulttest PRIVATE -Wl,--wrap=mmap,--wrap=mprotect,--wrap=munmap)
  if(QCA_HAVE_EXPLICIT_BZERO)
    target_compile_definitions(securememoryfaulttest PRIVATE QCA_HAVE_EXPLICIT_BZERO)
  endif()
  add_test(NAME SecureMemoryFaults COMMAND securememoryfaulttest)
endif()
