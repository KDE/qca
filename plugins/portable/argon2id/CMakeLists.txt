# Only compiled when a provider consumes the objects. No separate installed library.
add_library(qca-portable-argon2id OBJECT
  portable_argon2id.cpp
  upstream/src/argon2.c
  upstream/src/core.c
  upstream/src/encoding.c
  upstream/src/ref.c
  upstream/src/blake2/blake2b.c)
set_target_properties(qca-portable-argon2id PROPERTIES
  POSITION_INDEPENDENT_CODE ON
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  AUTOMOC OFF
  C_STANDARD 99
  C_STANDARD_REQUIRED ON)
target_include_directories(qca-portable-argon2id PRIVATE upstream/include)
target_link_libraries(qca-portable-argon2id PRIVATE Qt${QT_MAJOR_VERSION}::Core ${QCA_LIB_NAME})
target_compile_definitions(qca-portable-argon2id PRIVATE ARGON2_NO_THREADS QCA_ARGON2_INTERNAL)

# Keep the embedded C implementation private even in a statically linked
# application that also links its own libargon2 or BLAKE2 implementation.
set(argon2_symbols
  argon2_type2string argon2_ctx argon2_hash
  argon2i_hash_encoded argon2i_hash_raw argon2d_hash_encoded argon2d_hash_raw
  argon2id_hash_encoded argon2id_hash_raw argon2_verify argon2i_verify
  argon2d_verify argon2id_verify argon2d_ctx argon2i_ctx argon2id_ctx
  argon2_verify_ctx argon2d_verify_ctx argon2i_verify_ctx argon2id_verify_ctx
  argon2_error_message argon2_encodedlen
  init_block_value copy_block xor_block allocate_memory free_memory
  secure_wipe_memory FLAG_clear_internal_memory clear_internal_memory
  finalize index_alpha fill_memory_blocks validate_inputs fill_first_blocks
  initial_hash initialize fill_segment decode_string encode_string b64len numlen
  blake2b_init_param blake2b_init blake2b_init_key blake2b_update
  blake2b_final blake2b blake2b_long)
# Visual Studio cannot reliably express per-language target definitions in
# a mixed C/C++ target. Attach the renaming definitions to the C sources.
set(argon2_c_sources
  upstream/src/argon2.c
  upstream/src/core.c
  upstream/src/encoding.c
  upstream/src/ref.c
  upstream/src/blake2/blake2b.c)
# Keep vendored upstream sources unmodified and independent of the
# embedding application's warning policy. Our C++ wrapper remains strict.
if(MSVC)
  set_property(SOURCE ${argon2_c_sources} APPEND PROPERTY COMPILE_OPTIONS /w /WX-)
elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set_property(SOURCE ${argon2_c_sources} APPEND PROPERTY COMPILE_OPTIONS -w)
endif()
foreach(symbol IN LISTS argon2_symbols)
  set_property(SOURCE ${argon2_c_sources} APPEND PROPERTY
    COMPILE_DEFINITIONS "${symbol}=qca_internal_${symbol}")
endforeach()
