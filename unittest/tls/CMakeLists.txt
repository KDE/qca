ENABLE_TESTING()

set(tlsunittest_bin_SRCS tlsunittest.cpp)

add_executable(tlsunittest ${tlsunittest_bin_SRCS} )

target_link_qca_test_libraries(tlsunittest)
if(QCA_BORINGSSL_ROOT)
    target_compile_definitions(tlsunittest PRIVATE QCA_TEST_BORINGSSL)
endif()

add_qca_test(tlsunittest "TransportLayerSecurity")
