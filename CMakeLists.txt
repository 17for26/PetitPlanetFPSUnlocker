cmake_minimum_required(VERSION 3.18)
project(petit_planet_fps_unlocker LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ENABLE_LOG "Enable Android logcat output" OFF)

add_library(arm64-v8a SHARED src/main.cpp)
target_include_directories(arm64-v8a PRIVATE include)

target_compile_options(arm64-v8a PRIVATE
    -Wall -Wextra -Wpedantic
    -O3 -ffunction-sections -fdata-sections
)

target_link_options(arm64-v8a PRIVATE
    -Wl,--gc-sections -Wl,--strip-all
)

set_target_properties(arm64-v8a PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

if(ENABLE_LOG)
    target_compile_definitions(arm64-v8a PRIVATE ENABLE_LOG)
    target_link_libraries(arm64-v8a PRIVATE log)
endif()
