cmake_minimum_required(VERSION 3.18)
project(petit_planet_fps_unlocker)

set(CMAKE_CXX_STANDARD 17)

add_library(arm64-v8a SHARED src/main.cpp src/And64InlineHook.cpp)
target_include_directories(arm64-v8a PRIVATE include)
target_link_libraries(arm64-v8a log dl)

set_target_properties(arm64-v8a PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET hidden
)
