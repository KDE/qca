# SPDX-License-Identifier: BSD-3-Clause
find_package(Qt6 REQUIRED COMPONENTS Gui)
qt_add_executable(qca_android_native_smoke MANUAL_FINALIZATION main.cpp)
# qt_add_executable uses the keyword target_link_libraries signature.
# This smoke test explicitly imports the static Android provider.
target_link_libraries(qca_android_native_smoke PRIVATE ${QCA_LIB_NAME} qca-android Qt6::Gui)
set_target_properties(qca_android_native_smoke PROPERTIES
  QT_ANDROID_PACKAGE_NAME "org.qtproject.qca.native_test")
qt_finalize_executable(qca_android_native_smoke)
