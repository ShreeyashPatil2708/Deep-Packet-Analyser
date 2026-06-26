#include "pcap_reader.h"
#include <iostream>
#include <cstring>

namespace PacketAnalyzer {

// Magic numbers for PCAP files
constexpr uint32_t PCAP_MAGIC_NATIVE = 0xa1b2c3d4;  // Native byte order
constexpr uint32_t PCAP_MAGIC_SWAPPED = 0xd4c3b2a1; // Swapped byte order

PcapReader::~PcapReader() {
    close();
}

bool PcapReader::open(const std::string& filename) {
    // Close any previously opened file
    close();
    
    // Open in binary mode - this is crucial for reading raw bytes
    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) {
        std::cerr << "Error: Could not open file: " << filename << std::endl;
        return false;
    }
    
    // Read the global header (first 24 bytes of the file)
    file_.read(reinterpret_cast<char*>(&global_header_), sizeof(PcapGlobalHeader));
    if (!file_.good()) {
        std::cerr << "Error: Could not read PCAP global header" << std::endl;
        close();
        return false;
    }
    
    // Check the magic number to determine byte order
    if (global_header_.magic_number == PCAP_MAGIC_NATIVE) {
        needs_byte_swap_ = false;
    } else if (global_header_.magic_number == PCAP_MAGIC_SWAPPED) {
        needs_byte_swap_ = true;
        // Swap the header fields we've already read
        global_header_.version_major = maybeSwap16(global_header_.version_major);
        global_header_.version_minor = maybeSwap16(global_header_.version_minor);
        global_header_.snaplen = maybeSwap32(global_header_.snaplen);
        global_header_.network = maybeSwap32(global_header_.network);
    } else {
        std::cerr << "Error: Invalid PCAP magic number: 0x" 
                  << std::hex << global_header_.magic_number << std::dec << std::endl;
        close();
        return false;
    }
    
    std::cout << "Opened PCAP file: " << filename << std::endl;
    std::cout << "  Version: " << global_header_.version_major << "." 
              << global_header_.version_minor << std::endl;
    std::cout << "  Snaplen: " << global_header_.snaplen << " bytes" << std::endl;
    std::cout << "  Link type: " << global_header_.network 
              << (global_header_.network == 1 ? " (Ethernet)" : "") << std::endl;
    
    return true;
}

bool PcapReader::openLive(const std::string& interface, int snaplen, int timeout_ms) {
    close();

    live_handle_ = pcap_open_live(interface.c_str(), snaplen,
                                  /*promisc=*/1, timeout_ms, errbuf_);
    if (!live_handle_) {
        std::cerr << "Error: Could not open interface '" << interface
                  << "': " << errbuf_ << std::endl;
        return false;
    }

    live_mode_ = true;

    // Build a synthetic global header so the rest of the pipeline works unchanged
    global_header_.magic_number  = 0xa1b2c3d4;
    global_header_.version_major = 2;
    global_header_.version_minor = 4;
    global_header_.thiszone      = 0;
    global_header_.sigfigs       = 0;
    global_header_.snaplen       = static_cast<uint32_t>(snaplen);
    global_header_.network       = static_cast<uint32_t>(pcap_datalink(live_handle_));

    std::cout << "Live capture on: " << interface << std::endl;
    std::cout << "  Snaplen:   " << snaplen << " bytes" << std::endl;
    std::cout << "  Link type: " << global_header_.network
              << (global_header_.network == 1 ? " (Ethernet)" : "") << std::endl;

    return true;
}

void PcapReader::breakLoop() {
    if (live_handle_) pcap_breakloop(live_handle_);
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    if (live_handle_) {
        pcap_close(live_handle_);
        live_handle_ = nullptr;
    }
    live_mode_ = false;
    needs_byte_swap_ = false;
}

bool PcapReader::readNextPacket(RawPacket& packet) {
    // ── Live capture path ────────────────────────────────────────────────────
    if (live_mode_) {
        if (!live_handle_) return false;

        struct pcap_pkthdr* pkthdr = nullptr;
        const u_char*       pkt_data = nullptr;

        while (true) {
            int ret = pcap_next_ex(live_handle_, &pkthdr, &pkt_data);
            if (ret == 1) {
                // Got a packet
                packet.header.ts_sec   = static_cast<uint32_t>(pkthdr->ts.tv_sec);
                packet.header.ts_usec  = static_cast<uint32_t>(pkthdr->ts.tv_usec);
                packet.header.incl_len = pkthdr->caplen;
                packet.header.orig_len = pkthdr->len;
                packet.data.assign(pkt_data, pkt_data + pkthdr->caplen);
                return true;
            }
            if (ret == 0) continue;  // read timeout — loop again
            // ret == -1: error   ret == -2: pcap_breakloop() was called
            return false;
        }
    }

    // ── File (offline) path ──────────────────────────────────────────────────
    if (!file_.is_open()) {
        return false;
    }
    
    // Read the packet header (16 bytes)
    file_.read(reinterpret_cast<char*>(&packet.header), sizeof(PcapPacketHeader));
    if (!file_.good()) {
        // End of file or error
        return false;
    }
    
    // Swap bytes if needed
    if (needs_byte_swap_) {
        packet.header.ts_sec = maybeSwap32(packet.header.ts_sec);
        packet.header.ts_usec = maybeSwap32(packet.header.ts_usec);
        packet.header.incl_len = maybeSwap32(packet.header.incl_len);
        packet.header.orig_len = maybeSwap32(packet.header.orig_len);
    }
    
    // Sanity check on packet length
    if (packet.header.incl_len > global_header_.snaplen || 
        packet.header.incl_len > 65535) {
        std::cerr << "Error: Invalid packet length: " << packet.header.incl_len << std::endl;
        return false;
    }
    
    // Read the packet data
    packet.data.resize(packet.header.incl_len);
    file_.read(reinterpret_cast<char*>(packet.data.data()), packet.header.incl_len);
    if (!file_.good()) {
        std::cerr << "Error: Could not read packet data" << std::endl;
        return false;
    }
    
    return true;
}

uint16_t PcapReader::maybeSwap16(uint16_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
}

uint32_t PcapReader::maybeSwap32(uint32_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF000000) >> 24) |
           ((value & 0x00FF0000) >> 8)  |
           ((value & 0x0000FF00) << 8)  |
           ((value & 0x000000FF) << 24);
}

} // namespace PacketAnalyzer
