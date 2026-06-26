cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(SOURCES
    src/dpi_mt.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

include_directories(${CMAKE_SOURCE_DIR}/include)

add_executable(dpi_engine ${SOURCES})

# libpcap (live capture)
find_library(PCAP_LIB pcap)
target_link_libraries(dpi_engine PRIVATE ${PCAP_LIB} pthread)

# Include / lib paths for both Apple Silicon and Intel Homebrew locations
target_include_directories(dpi_engine PRIVATE
    /opt/homebrew/opt/libpcap/include
    /usr/local/opt/libpcap/include)

target_link_directories(dpi_engine PRIVATE
    /opt/homebrew/opt/libpcap/lib
    /usr/local/opt/libpcap/lib)

if(APPLE)
    target_compile_options(dpi_engine PRIVATE -Wno-macro-redefined)
endif()