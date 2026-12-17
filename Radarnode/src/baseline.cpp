// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "baseline.h"
#include <map>
#include <list>
#include <cmath>

static const int   MAX_DEVICES  = 300;
static const int   MIN_OBS      = 3;     // ambient scans before entry is trusted
static const float MOBILE_SIGMA = 8.0f;  // dBm σ above which device is considered mobile
static const int   MIN_DELTA    = 5;     // dBm shift from snapshot = moved since pre-trigger

struct BaselineEntry {
    String  mac;
    int     count = 0;
    float   mean = 0.0f;
    float   m2 = 0.0f;        // Welford M2 accumulator
    int     snapRssi = 0;  // RSSI at most recent ambient scan (pre-trigger snapshot)
};

static std::map<String, std::list<BaselineEntry>::iterator> bIndex;
static std::list<BaselineEntry>                              bList;

void initializeBaseline() {}

void updateBaseline(const String &mac, int rssi) {
    auto it = bIndex.find(mac);
    if (it != bIndex.end()) {
        bList.splice(bList.begin(), bList, it->second);
        BaselineEntry &e = *it->second;
        e.count++;
        float delta = (float)rssi - e.mean;
        e.mean    += delta / (float)e.count;
        e.m2      += delta * ((float)rssi - e.mean);
        e.snapRssi = rssi;
    } else {
        if ((int)bList.size() >= MAX_DEVICES) {
            auto lru = std::prev(bList.end());
            bIndex.erase(lru->mac);
            bList.erase(lru);
        }
        BaselineEntry e;
        e.mac      = mac;
        e.count    = 1;
        e.mean     = (float)rssi;
        e.m2       = 0.0f;
        e.snapRssi = rssi;
        bList.push_front(e);
        bIndex[mac] = bList.begin();
    }
}

bool isKnownBaseline(const String &mac, int rssi) {
    auto it = bIndex.find(mac);
    if (it == bIndex.end()) return false;           // never seen in ambient scan
    const BaselineEntry &e = *it->second;
    if (e.count < MIN_OBS) return false;            // insufficient history

    float variance = e.m2 / (float)(e.count - 1);   // count >= MIN_OBS (3) guaranteed above
    float sigma    = sqrtf(variance);
    if (sigma > MOBILE_SIGMA) return false;         // historically mobile device

    if (abs(rssi - e.snapRssi) >= MIN_DELTA) return false;  // RSSI shifted since pre-trigger

    return true;  // stable history, stable RSSI — known ambient
}
