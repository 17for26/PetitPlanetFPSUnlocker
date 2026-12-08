cmake_minimum_required(VERSION 3.18)
project(petit_planet_fps_unlocker)

set(CMAKE_CXX_STANDARD 17)
set(DOBBY_GENERATE_SHARED OFF CACHE BOOL "" FORCE)
set(DOBBY_BUILD_EXAMPLE OFF CACHE BOOL "" FORCE)
set(DOBBY_BUILD_TEST OFF CACHE BOOL "" FORCE)

add_subdirectory(Dobby)

add_library(arm64-v8a SHARED src/main.cpp)
target_include_directories(arm64-v8a PRIVATE include Dobby/include)
target_link_libraries(arm64-v8a dobby_static log dl)

set_target_properties(arm64-v8a PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET hidden
)
