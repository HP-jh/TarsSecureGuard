cmake_minimum_required(VERSION 3.5.0)
project(tsgcore)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})

add_library(tsgcore SHARED napi_init.cpp)

target_include_directories(tsgcore PRIVATE ${NATIVERENDER_ROOT_PATH})
target_link_libraries(tsgcore PUBLIC libace_napi.z.so)