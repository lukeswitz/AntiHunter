#pragma once
#include <mutex>
#include <string>

#include "psram_allocator.h"

namespace antihunter {
    using ResultsText = std::basic_string<char, std::char_traits<char>, CacheAllocator<char>>;
    extern ResultsText lastResults;
    extern std::mutex lastResultsMutex;
    inline void setLastResults(const std::string &s) { lastResults.assign(s.data(), s.size()); }
}
