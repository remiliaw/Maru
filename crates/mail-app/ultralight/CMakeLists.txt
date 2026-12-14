cmake_minimum_required(VERSION 3.20)
project(MaruRenderer LANGUAGES CXX)
find_package(Ultralight 2.0.0 EXACT CONFIG REQUIRED)
get_filename_component(SDK_ROOT "${ULTRALIGHT_INCLUDE_DIR}" DIRECTORY)
file(STRINGS "${SDK_ROOT}/VERSION.txt" SDK_VERSION LIMIT_COUNT 1)
if(NOT SDK_VERSION STREQUAL "2.0.0-beta.3")
    message(FATAL_ERROR "Maru requires Ultralight SDK 2.0.0-beta.3")
endif()

add_executable(maru-render reader.cpp)
target_compile_features(maru-render PRIVATE cxx_std_20)
target_link_libraries(maru-render PRIVATE Ultralight::AppCore)
set_target_properties(maru-render PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/ultralight$<0:>")
ultralight_copy_runtime_files(maru-render)
add_custom_command(TARGET maru-render POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory "${SDK_ROOT}/license" "$<TARGET_FILE_DIR:maru-render>/license")
