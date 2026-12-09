// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "pcap.h"
#include "ah_network.h"
#include "hardware.h"
#include "sd_store.h"
#include <atomic>
#include <vector>

extern uint8_t g_radio;
extern uint8_t g_band;
extern volatile bool g_active;
extern std::atomic<uint32_t> g_maxFileMB;
extern std::atomic<uint32_t> g_frames;
extern std::atomic<uint32_t> g_bytes;
extern std::atomic<uint32_t> g_dropped;
extern std::atomic<uint8_t> g_curChan;
extern uint32_t g_startMs;
extern uint32_t g_endMs;
extern std::atomic<uint32_t> g_autoBudgetMB;
extern std::atomic<uint32_t> g_freeFloorMB;
extern uint64_t pcapSdFreeBytes();

// cppcheck-suppress unusedFunction // pcap.h API, called from network.cpp in the full tree
String getPcapListJson() {
    String j = "[";
    if (!SafeSD::isAvailable()) return j + "]";

    fs::File dir = SafeSD::open(PCAP_DIR);
    if (!dir || !dir.isDirectory()) {
        if (dir) dir.close();
        return j + "]";
    }

    const String activePath = g_active ? getPcapFilePath() : String("");
    bool first = true;
    for (fs::File f = dir.openNextFile(); f; f = dir.openNextFile()) {
        if (f.isDirectory()) { f.close(); continue; }
        String name = f.name();
        const int slash = name.lastIndexOf('/');
        if (slash >= 0) name = name.substring(slash + 1);
        if (!name.endsWith(".pcap")) { f.close(); continue; }
        if (!first) j += ",";
        first = false;
        j += "{\"name\":\"" + jsonEscape(name) + "\",\"size\":" + String((uint32_t)f.size());
        j += ",\"active\":" + String(activePath.endsWith(name) ? "true" : "false") + "}";
        f.close();
    }
    dir.close();
    return j + "]";
}

// cppcheck-suppress unusedFunction // pcap.h API, called from network.cpp in the full tree
uint32_t pcapDeleteAll() {
    if (!SafeSD::isAvailable()) return 0;

    std::vector<String> names;
    fs::File dir = SafeSD::open(PCAP_DIR);
    if (!dir || !dir.isDirectory()) {
        if (dir) dir.close();
        return 0;
    }
    for (fs::File f = dir.openNextFile(); f; f = dir.openNextFile()) {
        if (!f.isDirectory()) {
            String name = f.name();
            const int slash = name.lastIndexOf('/');
            if (slash >= 0) name = name.substring(slash + 1);
            if (name.endsWith(".pcap")) names.push_back(name);
        }
        f.close();
    }
    dir.close();

    uint32_t removed = 0;
    for (const String &n : names) {
        if (pcapDeleteFile(n)) removed++;
    }
    return removed;
}

// cppcheck-suppress unusedFunction // pcap.h API, called from network.cpp in the full tree
String getPcapStatusJson() {
    String j = "{";
    j += "\"active\":" + String(g_active ? "true" : "false");
    // cppcheck-suppress knownConditionTrueFalse // constant per target, true on C5
    j += ",\"dualBand\":" + String(pcapDualBandCapable() ? "true" : "false");
    j += ",\"radio\":" + String(g_radio);
    j += ",\"band\":" + String(g_band);
    j += ",\"channel\":" + String(g_curChan.load());
    j += ",\"frames\":" + String(g_frames.load());
    j += ",\"bytes\":" + String(g_bytes.load());
    j += ",\"dropped\":" + String(g_dropped.load());
    j += ",\"elapsed\":" + String((((g_active ? millis() : g_endMs) - g_startMs) / 1000));
    j += ",\"file\":\"" + jsonEscape(getPcapFilePath()) + "\"";
    j += ",\"sd\":" + String(SafeSD::isAvailable() ? "true" : "false");
    j += ",\"budgetMB\":" + String(g_autoBudgetMB.load());
    j += ",\"floorMB\":" + String(g_freeFloorMB.load());
    j += ",\"maxFileMB\":" + String(g_maxFileMB.load());
    j += ",\"freeMB\":" + String(SafeSD::isAvailable() ? (uint32_t)(pcapSdFreeBytes() / (1024ULL * 1024ULL)) : 0);
    j += "}";
    return j;
}
