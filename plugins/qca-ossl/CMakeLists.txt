# QCA OSSL

if(QCA_BORINGSSL_ROOT)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT PLUGIN_TYPE STREQUAL "MODULE" OR NOT LOAD_SHARED_PLUGINS)
    message(FATAL_ERROR "BoringSSL requires a loadable Linux qca-ossl module")
  endif()

  # Keep these targets local to qca-ossl. Other modules can still use OpenSSL.
  find_package(Threads REQUIRED)
  if(NOT EXISTS "${QCA_BORINGSSL_ROOT}/include/openssl/is_boringssl.h")
    message(FATAL_ERROR "QCA_BORINGSSL_ROOT must point to a BoringSSL installation")
  endif()
  foreach(library IN ITEMS ssl crypto)
    unset(_boringssl_archive CACHE)
    find_file(_boringssl_archive NAMES "lib${library}.a"
              PATHS "${QCA_BORINGSSL_ROOT}" PATH_SUFFIXES lib lib64
              NO_DEFAULT_PATH REQUIRED)
    add_library(qca-boringssl-${library} STATIC IMPORTED)
    set_target_properties(qca-boringssl-${library} PROPERTIES
      IMPORTED_LOCATION "${_boringssl_archive}"
      INTERFACE_INCLUDE_DIRECTORIES "${QCA_BORINGSSL_ROOT}/include")
  endforeach()
  unset(_boringssl_archive CACHE)
  target_link_libraries(qca-boringssl-crypto INTERFACE Threads::Threads)
  set(qca_ossl_ssl qca-boringssl-ssl)
  set(qca_ossl_crypto qca-boringssl-crypto)
else()
  include(QcaOpenSSL)
  if(WITH_ossl_PLUGIN STREQUAL "yes")
    qca_find_openssl(REQUIRED)
  else()
    qca_find_openssl()
  endif()
  set(qca_ossl_ssl OpenSSL::SSL)
  set(qca_ossl_crypto OpenSSL::Crypto)
endif()

if(TARGET ${qca_ossl_ssl} AND TARGET ${qca_ossl_crypto})
  enable_plugin("ossl")

  include(CheckCXXSymbolExists)
  include(CheckCXXSourceCompiles)
  include(CMakePushCheckState)

  cmake_push_check_state(RESET)
  get_target_property(_qca_openssl_include_dirs
                      ${qca_ossl_crypto} INTERFACE_INCLUDE_DIRECTORIES)
  if(_qca_openssl_include_dirs)
    set(CMAKE_REQUIRED_INCLUDES "${_qca_openssl_include_dirs}")
  endif()
  set(CMAKE_REQUIRED_LIBRARIES ${qca_ossl_crypto})

  if(NOT QCA_BORINGSSL_ROOT)
    check_cxx_symbol_exists(OPENSSL_IS_BORINGSSL "openssl/opensslv.h" QCA_OSSL_FOUND_BORINGSSL)
    if(QCA_OSSL_FOUND_BORINGSSL)
      message(FATAL_ERROR "Select BoringSSL with QCA_BORINGSSL_ROOT")
    endif()
  endif()

  macro(openssl_evp_detect symbol feature)
    check_cxx_symbol_exists(${symbol} "openssl/evp.h" HAVE_OPENSSL_${feature})
    if(HAVE_OPENSSL_${feature})
      list(APPEND QCA_OSSL_COMPILE_DEFINITIONS HAVE_OPENSSL_${feature})
    endif()
  endmacro()

  openssl_evp_detect(EVP_sha SHA0)
  openssl_evp_detect(EVP_md2 MD2)
  openssl_evp_detect(EVP_aes_128_ccm AES_CCM)
  openssl_evp_detect(EVP_aes_128_cfb AES_CFB)
  openssl_evp_detect(EVP_aes_128_ctr AES_CTR)
  openssl_evp_detect(EVP_aes_128_gcm AES_GCM)
  openssl_evp_detect(EVP_des_cfb DES_CFB)
  openssl_evp_detect(EVP_des_ofb DES_OFB)
  openssl_evp_detect(EVP_sha3_224 SHA3_224)
  openssl_evp_detect(EVP_sha3_256 SHA3_256)
  openssl_evp_detect(EVP_sha3_384 SHA3_384)
  openssl_evp_detect(EVP_sha3_512 SHA3_512)
  openssl_evp_detect(EVP_blake2b512 BLAKE2B_512)

  check_cxx_symbol_exists(PKCS7_encrypt "openssl/pkcs7.h" HAVE_OPENSSL_PKCS7_ENCRYPT)
  if(HAVE_OPENSSL_PKCS7_ENCRYPT)
    list(APPEND QCA_OSSL_COMPILE_DEFINITIONS HAVE_OPENSSL_PKCS7_ENCRYPT)
  endif()

  check_cxx_source_compiles("
    #include <openssl/evp.h>
    #include <openssl/kdf.h>
    #if OPENSSL_VERSION_NUMBER < 0x30200000L || defined(LIBRESSL_VERSION_NUMBER)
    #error No native Argon2id API
    #endif
    int main() { return 0; }
  " QCA_OSSL_HAS_ARGON2_API)

  set(CMAKE_REQUIRED_LIBRARIES ${qca_ossl_ssl} ${qca_ossl_crypto})
  check_cxx_symbol_exists(SSL_get_extms_support "openssl/ssl.h" HAVE_OPENSSL_EXTMS_SUPPORT)
  if(HAVE_OPENSSL_EXTMS_SUPPORT)
    list(APPEND QCA_OSSL_COMPILE_DEFINITIONS HAVE_OPENSSL_EXTMS_SUPPORT)
  endif()

  check_cxx_symbol_exists(SSL_CTX_set_ciphersuites "openssl/ssl.h" HAVE_OPENSSL_SET_CIPHERSUITES)
  if(HAVE_OPENSSL_SET_CIPHERSUITES)
    list(APPEND QCA_OSSL_COMPILE_DEFINITIONS HAVE_OPENSSL_SET_CIPHERSUITES)
  endif()

  if(QCA_BORINGSSL_ROOT)
    check_cxx_symbol_exists(SSL_CTX_set1_tls13_ciphers "openssl/ssl.h" QCA_BORINGSSL_HAS_TLS13_CIPHERS)
    if(NOT QCA_BORINGSSL_HAS_TLS13_CIPHERS)
      message(FATAL_ERROR "BoringSSL must provide SSL_CTX_set1_tls13_ciphers")
    endif()
  endif()

  check_cxx_symbol_exists(SSL_CTX_set_client_hello_cb "openssl/ssl.h" HAVE_OPENSSL_CLIENT_HELLO_CB)
  if(HAVE_OPENSSL_CLIENT_HELLO_CB)
    list(APPEND QCA_OSSL_COMPILE_DEFINITIONS HAVE_OPENSSL_CLIENT_HELLO_CB)
  endif()

  if(BUILD_TESTS)
    check_cxx_symbol_exists(LIBRESSL_VERSION_NUMBER "openssl/opensslv.h" QCA_OSSL_USES_LIBRESSL)
  endif()

  cmake_pop_check_state()

  set(QCA_OSSL_SOURCES
      qca-ossl.cpp
      basetlscontext.cpp
      basetlscontext.h
      dtlscontext.cpp
      dtlscontext.h
      tlscontext.cpp
      tlscontext.h
      certcontext.cpp
      certcontext.h
      pkeycontext.cpp
      pkeycontext.h
      utils.cpp
      utils.h
      keyutils.cpp
      keyutils.h
      rsakey.cpp
      rsakey.h
      ed25519key.cpp
      ed25519key.h
      dhkey.cpp
      dhkey.h
      digestsignature.cpp
      digestsignature.h
      keycontext.h
      )
  if(NOT QCA_BORINGSSL_ROOT)
    list(APPEND QCA_OSSL_SOURCES dsakey.cpp dsakey.h)
  endif()

  add_library(qca-ossl ${PLUGIN_TYPE} ${QCA_OSSL_SOURCES})
  if(NOT QCA_OSSL_HAS_ARGON2_API)
    target_sources(qca-ossl PRIVATE $<TARGET_OBJECTS:qca-portable-argon2id>)
    target_compile_definitions(qca-ossl PRIVATE QCA_OSSL_PORTABLE_ARGON2ID)
  endif()

  if(APPLE AND ${PLUGIN_TYPE} STREQUAL "MODULE")
    set_property(TARGET qca-ossl PROPERTY SUFFIX ".dylib")
  endif()


  target_compile_definitions(qca-ossl PRIVATE ${QCA_OSSL_COMPILE_DEFINITIONS})
  target_link_libraries(qca-ossl Qt${QT_MAJOR_VERSION}::Core)
  target_link_libraries(qca-ossl ${QCA_LIB_NAME})
  target_link_libraries(qca-ossl ${qca_ossl_ssl} ${qca_ossl_crypto})
  if(QCA_BORINGSSL_ROOT)
    # Bind archive symbols inside the module even when OpenSSL is already loaded.
    target_link_options(qca-ossl PRIVATE "LINKER:--exclude-libs,libssl.a:libcrypto.a" "LINKER:--no-undefined")
  endif()
  if(WIN32)
    # FindOpenSSL can construct OpenSSL targets from raw static archives.
    # Unlike package-provided targets, those omit OpenSSL's Windows system
    # libraries; the provider links OpenSSL directly and must carry them.
    target_link_libraries(qca-ossl ws2_32 crypt32 advapi32 user32 bcrypt)
  endif()

  if(PLUGIN_TYPE STREQUAL "STATIC" AND BUILD_OSSL_STATIC_PROVIDER)
    # Static providers for external consumers. Unlike qca-ossl this target
    # has no Qt plugin class, so linking it does not add a second
    # .qtmetadata section to the consumer.
    add_library(qca-ossl-provider STATIC ${QCA_OSSL_SOURCES})
    set_target_properties(qca-ossl-provider PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_compile_definitions(qca-ossl-provider PRIVATE
      QCA_OSSL_NO_QT_PLUGIN ${QCA_OSSL_COMPILE_DEFINITIONS})
    target_link_libraries(qca-ossl-provider Qt${QT_MAJOR_VERSION}::Core)
    target_link_libraries(qca-ossl-provider ${QCA_LIB_NAME})
    target_link_libraries(qca-ossl-provider OpenSSL::SSL OpenSSL::Crypto)
    if(WIN32)
      target_link_libraries(qca-ossl-provider ws2_32 crypt32 advapi32 user32 bcrypt)
    endif()
  endif()

  if(NOT DEVELOPER_MODE)
    install(TARGETS qca-ossl
            LIBRARY DESTINATION "${QCA_CRYPTO_INSTALL_DIR}"
            ARCHIVE DESTINATION "${QCA_CRYPTO_INSTALL_DIR}"
            RUNTIME DESTINATION "${QCA_CRYPTO_INSTALL_DIR}")

    install_pdb(qca-ossl ${QCA_CRYPTO_INSTALL_DIR})

    if(PLUGIN_TYPE STREQUAL "STATIC" AND BUILD_OSSL_STATIC_PROVIDER)
      install(TARGETS qca-ossl-provider
              ARCHIVE DESTINATION "${QCA_CRYPTO_INSTALL_DIR}")
    endif()
  endif()

else()
  disable_plugin("ossl")
endif()
