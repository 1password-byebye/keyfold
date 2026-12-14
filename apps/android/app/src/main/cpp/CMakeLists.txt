cmake_minimum_required(VERSION 3.22.1)
project(keyfold_jni LANGUAGES C)

set(PREBUILT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/prebuilt")

add_library(keyfold_ffi STATIC IMPORTED)
set_target_properties(keyfold_ffi PROPERTIES
    IMPORTED_LOCATION "${PREBUILT_DIR}/${ANDROID_ABI}/libkeyfold_ffi.a"
)

add_library(keyfold_jni SHARED keyfold_jni.c)
target_include_directories(keyfold_jni PRIVATE "${PREBUILT_DIR}/include")
target_link_libraries(keyfold_jni PRIVATE keyfold_ffi log)
