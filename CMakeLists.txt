cmake_minimum_required(VERSION 3.29)
project(libextupdate LANGUAGES C CXX)

# libextupdate: self-update from an app's latest GitHub release (see README.md). Consumed as a git submodule:
#     add_subdirectory(third_party/libextupdate EXCLUDE_FROM_ALL)
#     target_link_libraries(app PRIVATE extupdate)
# Built on libzcomms (zc_core / zc_fs / zc_os / zc_net). A host that already has libzcomms keeps its own copy (added
# before this one); otherwise the third_party/libzcomms submodule is used.

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    message(FATAL_ERROR "libextupdate builds with clang-cl (see CMakePresets.json)")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")     # static CRT, like every consumer
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
if(PROJECT_IS_TOP_LEVEL)
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

option(EXTUPDATE_TESTS "Build the libextupdate tests" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET zc_core)
    if(PROJECT_IS_TOP_LEVEL)
        set(ZCOMMS_UI OFF CACHE BOOL "" FORCE)
        set(ZCOMMS_TESTS OFF CACHE BOOL "" FORCE)
    endif()
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/third_party/libzcomms ${CMAKE_CURRENT_BINARY_DIR}/libzcomms EXCLUDE_FROM_ALL)
endif()
foreach(t zc_core zc_text zc_fs zc_os zc_net zc_flags zc_warnings)
    if(NOT TARGET ${t})
        message(FATAL_ERROR "libextupdate needs libzcomms target ${t}")
    endif()
endforeach()

if(NOT TARGET extupdate)
    file(GLOB extup_srcs CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
    add_library(extupdate STATIC ${extup_srcs})
    add_library(extupdate::extupdate ALIAS extupdate)
    target_include_directories(extupdate PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(extupdate PUBLIC zc_core zc_text zc_fs zc_os zc_net version PRIVATE zc_flags zc_warnings)
endif()

if(EXTUPDATE_TESTS)
    file(GLOB extup_test_srcs CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp)
    add_executable(extupdate-tests ${extup_test_srcs})
    target_include_directories(extupdate-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/libzcomms/tests)       # fuzz.h
    target_link_libraries(extupdate-tests PRIVATE extupdate zc_test_main zc_flags zc_warnings ws2_32)
    target_link_options(extupdate-tests PRIVATE $<$<BOOL:${ZCOMMS_CFG}>:/guard:cf>)

    # Console tool for trying a real repository's releases against a folder (examples/extup_check.cpp).
    add_executable(extupdate-check ${CMAKE_CURRENT_SOURCE_DIR}/examples/extup_check.cpp)
    target_link_libraries(extupdate-check PRIVATE extupdate zc_flags zc_warnings)
endif()

# Release side: cmake/extupdate_manifest.cmake writes SHA256SUMS.txt for a staged release folder. Its path, for an
# app's packaging script: ${EXTUPDATE_MANIFEST_SCRIPT}.
set(EXTUPDATE_MANIFEST_SCRIPT ${CMAKE_CURRENT_SOURCE_DIR}/cmake/extupdate_manifest.cmake CACHE INTERNAL "")
