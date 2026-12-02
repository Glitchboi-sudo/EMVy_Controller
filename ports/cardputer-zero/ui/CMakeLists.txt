# emvy-zero-ui — UI LVGL nativa para el Cardputer Zero (Debian arm64).
# Build NATIVO en el dispositivo (no cross): salida por fbdev /dev/fb0.
# Patrón de fetch de LVGL tomado de CardputerZero/template (v9.5.0).
cmake_minimum_required(VERSION 3.31)
project(emvy-zero-ui CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

include(FetchContent)

set(CONFIG_LV_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CONFIG_LV_BUILD_DEMOS    OFF CACHE BOOL "" FORCE)
set(LV_BUILD_CONF_PATH "${PROJECT_SOURCE_DIR}/lv_conf.h" CACHE PATH "" FORCE)

FetchContent_Declare(
    lvgl
    GIT_REPOSITORY https://github.com/lvgl/lvgl.git
    GIT_TAG        v9.5.0
    GIT_SHALLOW    TRUE
)
FetchContent_GetProperties(lvgl)
if(NOT lvgl_POPULATED)
    if(POLICY CMP0169)
        cmake_policy(PUSH)
        cmake_policy(SET CMP0169 OLD)
    endif()
    FetchContent_Populate(lvgl)
    if(POLICY CMP0169)
        cmake_policy(POP)
    endif()
endif()
add_subdirectory("${lvgl_SOURCE_DIR}" "${lvgl_BINARY_DIR}" EXCLUDE_FROM_ALL)

# fbdev-only: fija APP_USE_DRM=0 (lv_conf.h lo lee)
target_compile_definitions(lvgl PUBLIC APP_USE_DRM=0 LV_CONF_INCLUDE_SIMPLE=1)
# fix compilación de LVGL con gcc >= 15
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 15.0)
    target_compile_options(lvgl PRIVATE -Wno-stringop-overflow)
endif()

add_executable(emvy-zero-ui
    src/main.cpp
    src/supervisor_client.cpp
    src/input_evdev.cpp
    src/ui.cpp
)
target_include_directories(emvy-zero-ui PRIVATE
    "${lvgl_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_link_libraries(emvy-zero-ui PRIVATE lvgl pthread)
