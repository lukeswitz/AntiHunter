// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
struct Preferences {
    std::map<std::string, uint32_t> kv;
    bool isKey(const char *k) { return kv.count(k) != 0; }
    bool remove(const char *k) { return kv.erase(k) != 0; }
    uint32_t getUInt(const char *k, uint32_t d) { auto i = kv.find(k); return i == kv.end() ? d : i->second; }
    size_t putUInt(const char *k, uint32_t v) { kv[k] = v; return 4; }
};
