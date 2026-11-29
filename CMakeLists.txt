cmake_minimum_required(VERSION 3.25)
project(MacSentinel VERSION 0.2.0 LANGUAGES CXX OBJCXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_OSX_DEPLOYMENT_TARGET 13.0)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(SENTINEL_SANITIZE "Build with ASan + UBSan" OFF)

set(SENTINEL_WARNINGS -Wall -Wextra -Werror -Wno-unused-parameter)

if(SENTINEL_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# ---------------------------------------------------------------- core library
add_library(sentinel_core STATIC
  src/core/store.cpp
  src/core/codesign.cpp
  src/core/net_monitor.cpp
  src/core/fs_watcher.cpp
  src/core/dns_trust.cpp
  src/core/canary.cpp
  src/core/persistence.cpp
  src/core/posture.cpp
  src/core/engine.cpp
)
target_include_directories(sentinel_core PUBLIC ${CMAKE_SOURCE_DIR}/src)
target_compile_options(sentinel_core PRIVATE ${SENTINEL_WARNINGS})
target_link_libraries(sentinel_core PUBLIC
  "-framework CoreServices"
  "-framework Security"
  "-framework SystemConfiguration"
  "-framework CoreFoundation"
  sqlite3
)

# ---------------------------------------------------------------------- tests
enable_testing()
add_executable(sentinel_tests
  tests/test_main.cpp
  tests/it_store.cpp
  tests/it_codesign.cpp
  tests/it_net_monitor.cpp
  tests/it_fs_watcher.cpp
  tests/it_dns_trust.cpp
  tests/it_canary.cpp
  tests/it_persistence.cpp
  tests/it_posture.cpp
)
target_link_libraries(sentinel_tests PRIVATE sentinel_core)
target_include_directories(sentinel_tests PRIVATE ${CMAKE_SOURCE_DIR}/tests)
target_compile_options(sentinel_tests PRIVATE ${SENTINEL_WARNINGS})
add_test(NAME sentinel_tests COMMAND sentinel_tests)
set_tests_properties(sentinel_tests PROPERTIES TIMEOUT 180)

add_executable(sentinel_leak_harness tests/leak_harness.cpp)
target_link_libraries(sentinel_leak_harness PRIVATE sentinel_core)
target_include_directories(sentinel_leak_harness PRIVATE ${CMAKE_SOURCE_DIR}/tests)
target_compile_options(sentinel_leak_harness PRIVATE ${SENTINEL_WARNINGS})

# ------------------------------------------------------------------ menu bar app
add_executable(MacSentinel MACOSX_BUNDLE
  src/app/main.mm
  src/app/notifier.mm
  src/app/status_bar.mm
  src/app/ui_helpers.mm
  src/app/inspector_view.mm
  src/app/main_window.mm
)
target_link_libraries(MacSentinel PRIVATE sentinel_core
  "-framework AppKit"
  "-framework UserNotifications"
)
target_compile_options(MacSentinel PRIVATE ${SENTINEL_WARNINGS} -fobjc-arc
  -Wno-deprecated-declarations)
set_source_files_properties(resources/AppIcon.icns PROPERTIES
  MACOSX_PACKAGE_LOCATION "Resources")
target_sources(MacSentinel PRIVATE resources/AppIcon.icns)
set_target_properties(MacSentinel PROPERTIES
  MACOSX_BUNDLE_INFO_PLIST ${CMAKE_SOURCE_DIR}/resources/Info.plist.in
  MACOSX_BUNDLE_ICON_FILE AppIcon.icns
  MACOSX_BUNDLE_BUNDLE_NAME MacSentinel
  MACOSX_BUNDLE_GUI_IDENTIFIER local.sentinel.monitor
)
add_custom_command(TARGET MacSentinel POST_BUILD
  COMMAND codesign --force --sign - "$<TARGET_BUNDLE_DIR:MacSentinel>"
  COMMENT "Ad-hoc signing MacSentinel.app"
)
