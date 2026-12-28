// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
// Shared internals for the ah_detect translation units (detect.cpp + detect_*.cpp).
// Small MAC helpers are inline here; stateful helpers are declared and defined once
// in detect.cpp.
#include "bounded.h"
#include "cache_shed.h"
#include "detect.h"
#include <list>

namespace ah_detect {

static inline uint64_t packMac(const uint8_t *m) {
    return ((uint64_t)m[0]<<40) | ((uint64_t)m[1]<<32) | ((uint64_t)m[2]<<24) |
           ((uint64_t)m[3]<<16) | ((uint64_t)m[4]<<8)  |  (uint64_t)m[5];
}
static inline void unpackMac(uint64_t v, uint8_t *m) {
    m[0]=(v>>40)&0xFF; m[1]=(v>>32)&0xFF; m[2]=(v>>24)&0xFF;
    m[3]=(v>>16)&0xFF; m[4]=(v>>8)&0xFF;  m[5]= v      &0xFF;
}
static inline String macStr(const uint8_t *m) {
    char buf[18];
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0],m[1],m[2],m[3],m[4],m[5]);
    return String(buf);
}

// Defined once in detect.cpp; shared across detect_*.cpp.
bool meshRateGate(const String &type, uint32_t minIntervalMs);

// Before inserting a new key: makes room in the cache region, shedding this map's oldest eighth by key()
// (a millis() stamp; ages are taken modulo 2^32 so the order survives the 49.7-day wrap).
template <typename M, typename K, typename F> static void cacheRoomBy(M &m, const K &k, F key) {
    if (m.find(k) != m.end()) return;
    cacheMakeRoomFor(m, millis(), [key](const typename M::mapped_type &v) { return (uint32_t)key(v); });
}
// For tables a web getter serializes whole into one String: a count bound keeps that String finite.
template <typename M, typename F> static void evictOldestBy(M &m, F key) {
    if (m.empty()) return;
    const uint32_t now = millis();
    auto oldest = m.begin();
    uint32_t oldestAge = now - (uint32_t)key(oldest->second);
    for (auto it = m.begin(); it != m.end(); ++it) {
        const uint32_t age = now - (uint32_t)key(it->second);
        if (age > oldestAge) { oldest = it; oldestAge = age; }
    }
    m.erase(oldest);
}
template <typename M, typename K, typename F> static void cacheRoomCapped(M &m, const K &k, size_t cap, F key) {
    if (m.size() >= cap && m.find(k) == m.end()) evictOldestBy(m, key);
    cacheRoomBy(m, k, key);
}
static constexpr size_t MAX_RECON = 2048;
static constexpr size_t MAX_PG_GRAPH = 2048;

static constexpr uint32_t FLEET_ANNOUNCE_MS = 10800000;
static constexpr uint8_t EV_MAX_SRCS = 8;

String evMacEntry(uint64_t k, int n);
String evClose(const String &ev, uint32_t ts);

template <typename M> static String evSrcCounts(const M &m, const char *label = "srcs") {
    uint64_t topK[EV_MAX_SRCS];
    unsigned topN[EV_MAX_SRCS];
    uint8_t topLen = 0;
    unsigned laa = 0;
    for (const auto &kv : m) {
        if ((kv.first >> 40) & 0x02) laa++;
        unsigned n = (unsigned)kv.second;
        uint8_t pos = topLen;
        while (pos > 0 && topN[pos - 1] < n) pos--;
        if (pos >= EV_MAX_SRCS) continue;
        uint8_t last = topLen < EV_MAX_SRCS ? topLen : EV_MAX_SRCS - 1;
        for (uint8_t j = last; j > pos; --j) { topK[j] = topK[j - 1]; topN[j] = topN[j - 1]; }
        topK[pos] = kv.first;
        topN[pos] = n;
        if (topLen < EV_MAX_SRCS) topLen++;
    }
    String list;
    for (uint8_t i = 0; i < topLen; ++i) {
        if (i) list += ",";
        list += evMacEntry(topK[i], (int)topN[i]);
    }
    return String("\"distinct\":") + String((unsigned)m.size()) + ",\"laa\":" + String(laa) + ",\"" + label + "\":[" + list + "]";
}

using PmkidLru = std::list<uint64_t, CacheAllocator<uint64_t>>;
struct PmkidBurst {
    CacheMap<uint64_t, uint32_t> bssidTs; // packed bssid -> ts
    CacheMap<uint64_t, uint64_t> hshkKeys;
    CacheSet<uint64_t> kdeBssids;
    uint32_t lastSeen{};
    PmkidLru::iterator lruPos{};
};

static constexpr uint8_t SAE_EV_SRCS = 4;
struct SaeCounter {
    uint16_t commits;
    uint16_t confirms;
    uint32_t windowStart;
    bool alerted;
    uint64_t srcs[SAE_EV_SRCS];
    uint8_t nSrc;
    uint16_t otherSrcCommits;
};

struct FragMsdu {
    uint16_t seqNum;
    uint8_t  lastFrag;
    uint32_t lastFragPN;
    bool     started;
    bool     firstProtected;
    uint32_t lastSeen;
};

struct LastDeauthFrame {
    uint8_t src[6];
    uint8_t dst[6];
    uint8_t bssid[6];
    uint16_t reason;
    int8_t rssi;
    uint8_t ch;
    uint8_t subtype;
};

struct BeaconForgeSeen { uint32_t mask; uint32_t lastMs; };

struct AssocSleepWindow {
    uint32_t windowStartMs{};
    FixedSet<uint64_t, 8> distinctSrc;
    uint16_t frames{};
    int8_t bestRssi{};
    uint8_t channel{};
    bool alerted{};
};

struct ProbeFloodWindow {
    uint32_t windowStartMs;
    uint16_t hits;         // probe-req frames matching tool fingerprint
    int8_t   bestRssi;
    uint8_t  channel;
    bool     alerted;
    char     ssid[33];
    uint64_t srcs[EV_MAX_SRCS];
    uint8_t  nSrc;
    uint16_t otherSrcFrames;
};

struct ProbeBehaveWindow {
    uint32_t windowStartMs{};
    FixedSet<uint64_t, 40> distinctSrc;
    int8_t bestRssi{};
    uint8_t channel{};
    bool alerted{};
    char ssid[33]{};
};

// ---- Types shared across the ah_detect TUs ----
struct ApBaseline {
    uint64_t lastTSF;
    uint32_t lastTSFSampleMs;
    uint16_t beaconInterval;
    uint32_t ieHash;
    char ssid[33];
    uint8_t channel;
    int8_t rssi;
    bool hasOweTransition;
    uint8_t oweTransitionBssid[6];
    bool isOpen;
    uint32_t lastSeen;
    char respSsid[33];
    uint32_t lastEvilEmitMs;
    uint64_t knownSsid;
    uint8_t tsfViolStreak;
    uint32_t tsfViolWindowMs;
    uint8_t  chanA;            // two most-recent distinct channels this BSSID
    uint8_t  chanB;            // beaconed on — both live => evil twin (2 radios)
    uint32_t chanAMs;
    uint32_t chanBMs;
    uint32_t lastMultichEmitMs;
    uint32_t lastTsfJumpMs;
};

struct TofPendingPing {
    uint32_t seqId;
    uint64_t txUs;
    char target[16];
};

struct AttackerHunt {
    uint8_t mac[6];
    char attackType[16];
    uint32_t startedAt;
    uint32_t lastKick;
};

// ---- Core globals defined in detect.cpp ----
extern std::recursive_mutex g_mtx;
extern PsramMap<uint64_t, ApBaseline> g_apBaseline;
extern std::atomic<bool> g_karmaEnabled;
extern std::atomic<bool> g_meshPwna;
extern std::atomic<bool> g_meshRadioEnabled;
extern std::atomic<bool> g_meshMeshRadio;
extern std::atomic<bool> g_attackerTrilatEnabled;
extern std::atomic<bool> g_meshAttackerHunt;
extern std::atomic<bool> g_meshTracker;
extern CacheMap<String, ReconAlert> g_recon;

// ---- Feature globals defined in detect_features.cpp ----
extern std::atomic<uint32_t> g_huntCooldown;
extern std::atomic<uint8_t> g_attackRespMask;
void attack_responseArm(const uint8_t *mac, const char *attackType);
void attack_responseCancel();
void attack_responsePump();
uint8_t attack_responsePending();
extern std::atomic<uint16_t> g_arSecsTrilat;
extern std::atomic<uint16_t> g_arSecsPcap;
extern std::atomic<uint16_t> g_arSecsDevice;
extern std::atomic<uint16_t> g_arSecsProbe;
extern std::atomic<uint16_t> g_arSecsDrone;
extern std::atomic<uint32_t> g_krackEvents;
extern PsramVec<String> g_baitSsids;
extern PsramMap<uint64_t, HandshakeReconstruction> g_hshk;
extern PsramMap<uint64_t, AttackerHunt> g_hunts;
extern PsramMap<uint64_t, KarmaCandidate> g_karma;
struct KarmaSsids {
    PsramVec<uint32_t> seen;
    PsramVec<String> shown;
};
extern PsramMap<uint64_t, KarmaSsids> g_karmaSsids;
extern CacheMap<uint32_t, ProbeGraphIdentity> g_pgGraph;
extern PsramMap<uint64_t, PwnagotchiSighting> g_pwna;
extern PsramMap<uint64_t, MeshRadioSighting> g_meshRadio;
extern PsramMap<String, TofPeer> g_tofPeers;
extern PsramVec<TofPendingPing> g_tofPending;

// Internal feature helpers also called from detect.cpp.
void karmaEmitBait(const uint8_t *targetBssid);
uint8_t classifyEapolMsg(uint16_t keyInfo);
void hshkRecord(const uint8_t *bssid, const uint8_t *sta, uint8_t msgNum,
                uint64_t replayCtr, int8_t rssi, const char *nodeId, uint32_t now);
void pwnagotchiObserve(const uint8_t *bssid, int8_t rssi, const uint8_t *ie, uint16_t ieLen);
bool isPwnagotchiBeacon(const uint8_t *frame, uint16_t len);
void meshRadioObserve(const uint8_t *mac, uint8_t addrType, uint8_t kind, int8_t rssi, const char *name);
void persistSnapshot();
void loadSnapshot();

// ---- Feature functions defined in detect_features.cpp ----
void tof_processPing(const String &fromNode, uint32_t seq, uint64_t theirTxUs);
void tof_processPong(const String &fromNode, uint32_t seqHint, uint64_t origTxEcho, uint64_t theirRxUs);
size_t tof_peerCount();
size_t tsf_count();
void karma_init();
size_t karma_candidateCount();
size_t karma_confirmedCount();
size_t pwnagotchi_count();
size_t meshradio_count();
size_t attacker_huntCount();
size_t hshk_count();
void pg_announceLocalIdentity(uint32_t hash, const char *localTrackId, int8_t rssi);
size_t pg_size();
void pg_init();
uint32_t pg_computeHashFromBytes(const uint8_t *ieFp12, const uint8_t *ieOrderBytes,
                                 uint8_t ieOrderLen, const uint8_t *chanSeq, uint8_t chanSeqLen);
void detect_logIncident(const String &raw, const char *src, const String &ev = String());
String detect_getIncidentsJson(size_t maxEntries);
void detect_clearIncidents();
size_t detect_incidentCount();

} // namespace ah_detect
