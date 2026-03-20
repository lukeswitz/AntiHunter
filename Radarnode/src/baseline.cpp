#include "baseline.h"
#include <map>
#include <list>
#include <cmath>

static const int   MAX_DEVICES     = 200;
static const int   MIN_OBS         = 5;
static const float SIGMA_THRESHOLD = 2.0f;

struct BaselineEntry {
    String  mac;
    int     count;
    float   mean;
    float   m2;       // Welford variance accumulator
    int     lastRssi;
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
        e.mean  += delta / (float)e.count;
        e.m2    += delta * ((float)rssi - e.mean);
        e.lastRssi = rssi;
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
        e.lastRssi = rssi;
        bList.push_front(e);
        bIndex[mac] = bList.begin();
    }
}

bool isKnownBaseline(const String &mac) {
    auto it = bIndex.find(mac);
    if (it == bIndex.end()) return false;
    const BaselineEntry &e = *it->second;
    if (e.count < MIN_OBS) return false;
    float variance = (e.count > 1) ? (e.m2 / (float)(e.count - 1)) : 0.0f;
    float sigma    = sqrtf(variance);
    // +5 dBm tolerance floor to avoid over-filtering on noisy environments
    return fabsf((float)e.lastRssi - e.mean) <= SIGMA_THRESHOLD * sigma + 5.0f;
}
