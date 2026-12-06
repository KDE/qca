ENABLE_TESTING()

set(symmetrickeyunittest_bin_SRCS symmetrickeyunittest.cpp)

add_executable( symmetrickeyunittest ${symmetrickeyunittest_bin_SRCS} )

target_link_qca_test_libraries(symmetrickeyunittest)

if(QCA_BORINGSSL_ROOT)
  target_compile_definitions(symmetrickeyunittest PRIVATE QCA_TEST_BORINGSSL)
  set_target_properties(symmetrickeyunittest PROPERTIES ENABLE_EXPORTS TRUE)
endif()

add_qca_test(symmetrickeyunittest "SymmetricKey")
