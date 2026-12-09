// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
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
