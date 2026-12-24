# ded-gui: optional Qt6 Widgets front end. The command line tool
# builds without Qt and without CMake (see ../Makefile); this file is
# only for the GUI.
#
#   cmake -S gui -B build-gui
#   cmake --build build-gui
#
# Needs qt6-base-dev (or equivalent) and libcapstone-dev. The
# optional Zydis backend (the Disasm: selector) is enabled with
#   cmake -S gui -B build-gui -DDED_ZYDIS=ON
# and needs libzydis-dev; without it the selector lists Zydis
# disabled. The core
# sources are C++26, so the GUI target is too; with a compiler whose
# C++26 mode is incomplete, point CMake at a newer one, e.g.
#   cmake -S gui -B build-gui -DCMAKE_CXX_COMPILER=clang++-23

cmake_minimum_required(VERSION 3.20)
project(ded-gui CXX)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)
find_library(CAPSTONE_LIBRARY capstone REQUIRED)

option(DED_ZYDIS "Build the optional Zydis disassembler backend" OFF)
if(DED_ZYDIS)
    find_path(ZYDIS_INCLUDE_DIR Zydis/Zydis.h REQUIRED)
    find_library(ZYDIS_LIBRARY Zydis REQUIRED)
endif()

add_executable(ded-gui
    main.cpp
    mainwindow.cpp
    session.cpp
    widgets.cpp
    # The CLI core, minus main.cpp and siggen.cpp
    ../analyzer.cpp
    ../annot.cpp
    ../binary.cpp
    ../compiler.cpp
    ../core.cpp
    ../disassembler.cpp
    ../flirt.cpp
    ../insnfmt.cpp
    ../ne.cpp
    ../omf.cpp
    ../options.cpp
    ../pipeline.cpp
    ../proto.cpp
    ../unpack.cpp
    ../utils.cpp
)
target_include_directories(ded-gui PRIVATE ..)
target_compile_options(ded-gui PRIVATE -Wall -Wextra)
target_link_libraries(ded-gui PRIVATE Qt6::Widgets ${CAPSTONE_LIBRARY})
if(DED_ZYDIS)
    target_compile_definitions(ded-gui PRIVATE DED_HAVE_ZYDIS)
    target_include_directories(ded-gui PRIVATE ${ZYDIS_INCLUDE_DIR})
    target_link_libraries(ded-gui PRIVATE ${ZYDIS_LIBRARY})
endif()
