# SPDX-License-Identifier: BSD-3-Clause
enable_plugin("android")
add_library(qca-android ${PLUGIN_TYPE} qca-android.cpp)
target_sources(qca-android PRIVATE $<TARGET_OBJECTS:qca-portable-argon2id>)
target_link_libraries(qca-android Qt${QT_MAJOR_VERSION}::Core ${QCA_LIB_NAME})
if(NOT BUILD_WITH_QT6)
  target_link_libraries(qca-android Qt5::AndroidExtras)
endif()
if(NOT DEVELOPER_MODE)
  install(TARGETS qca-android
          LIBRARY DESTINATION "${QCA_CRYPTO_INSTALL_DIR}"
          ARCHIVE DESTINATION "${QCA_CRYPTO_INSTALL_DIR}"
          RUNTIME DESTINATION "${QCA_CRYPTO_INSTALL_DIR}")
endif()
