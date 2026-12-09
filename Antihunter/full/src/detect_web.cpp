// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "detect.h"
#include "hardware.h"
#include "ah_network.h"
#include "scanner.h"
#include "main.h"
#include "sd_store.h"
#include <SD.h>
#include <WiFi.h>
#include <atomic>
#include <mutex>
#include <vector>
#include "detect_internal.h"

extern std::atomic<bool> g_detectVerbose;
extern const char *kDetectLogs[];
extern const size_t kDetectLogCount;

namespace ah_detect {

extern std::mutex g_fleetMtx;
extern uint8_t g_selfApMac[6];
extern bool g_selfApMacValid;
uint32_t fleetJitterMs();

extern std::atomic<uint32_t> g_droppedWifi;
extern std::atomic<uint32_t> g_droppedBle;
extern std::atomic<uint32_t> g_meshGated;
extern CacheMap<uint64_t, PmkidBurst> g_pmkidBursts;
extern CacheMap<uint64_t, SaeCounter> g_saeCounters;
extern CacheMap<uint64_t, FragMsdu> g_fragMsdu;
extern CacheMap<uint64_t, BeaconForgeSeen> g_beaconForgeFired;
extern CacheMap<uint64_t, AssocSleepWindow> g_assocSleep;
extern CacheMap<uint64_t, ProbeFloodWindow> g_probeFlood;
extern CacheMap<uint64_t, ProbeBehaveWindow> g_probeBehave;
extern PsramMap<String, RidClaim> g_ridClaims;
extern PsramMap<String, AlertCandidate> g_alerts;
extern PsramMap<String, uint8_t> g_quorumRequired;
extern PsramVec<PmkidHarvestEvent> g_pmkidLog;
extern PsramVec<EvilTwinEvent> g_evilTwinLog;
extern PsramVec<SsidConfusionEvent> g_ssidConfusionLog;
extern PsramVec<SaeDosEvent> g_saeDosLog;
extern PsramVec<OweAbuseEvent> g_oweAbuseLog;
extern PsramVec<FragAttackEvent> g_fragLog;
extern PsramVec<BleMalformedEvent> g_bleMalformedLog;
extern BloomFilter g_localBloom;
extern BloomFilter g_neighborBloom;
extern std::atomic<bool> g_sentinelScanMode;
extern std::atomic<bool> g_ppsLocked;
extern volatile uint32_t g_ppsLastEdge;
extern std::atomic<uint32_t> g_lastRealDeauthMs;
extern std::atomic<uint32_t> g_lastForgedDeauthMs;
extern LastDeauthFrame g_lastRealDeauth;
extern portMUX_TYPE g_lastRealDeauthMux;

static std::atomic<uint32_t> g_tofSeq{1};
static constexpr size_t MAX_TOF_PENDING = 16;

void tof_ping(const char *targetNode) {
    if (!targetNode || !meshEnabled) return;
    uint32_t seq = g_tofSeq.fetch_add(1);
    uint64_t txUs = getDisciplinedMicros();
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (g_tofPending.size() >= MAX_TOF_PENDING) g_tofPending.erase(g_tofPending.begin());
    TofPendingPing p{};
    p.seqId = seq;
    p.txUs = txUs;
    strncpy(p.target, targetNode, sizeof(p.target) - 1);
    g_tofPending.push_back(p);
    char buf[96];
    snprintf(buf, sizeof(buf), "%s: TOF_PING:%s:%u:%llu",
             getNodeId().c_str(), targetNode, (unsigned)seq, (unsigned long long)txUs);
    sendToSerial1(String(buf), true);
}

void tof_broadcastPing() { tof_ping("*"); }

static constexpr uint32_t FLEET_AP_ANSWER_MS = 30000;
static std::atomic<bool> g_fleetApAnswer{false};
static std::atomic<uint32_t> g_fleetApSentMs{0};

struct FleetUp {
    char id[8];
    uint32_t since;
};
static std::vector<FleetUp> g_fleetUp;
static constexpr size_t FLEET_UP_MAX = 48;

void fleetUpNote(const String &node, bool startup, uint32_t now) {
    for (auto &u : g_fleetUp) {
        if (strcmp(u.id, node.c_str()) != 0) continue;
        if (startup) u.since = now;
        return;
    }
    if (g_fleetUp.size() >= FLEET_UP_MAX) g_fleetUp.erase(g_fleetUp.begin());
    FleetUp u{};
    snprintf(u.id, sizeof(u.id), "%s", node.c_str());
    u.since = now;
    g_fleetUp.push_back(u);
}

static bool fleetApNeedsAnswer(const String &node) {
    const uint32_t sent = g_fleetApSentMs.load();
    if (sent == 0) return true;
    for (const auto &u : g_fleetUp) {
        if (strcmp(u.id, node.c_str()) == 0) return (int32_t)(u.since - sent) >= 0;
    }
    return true;
}

void fleetApWantAnswer(const String &node) {
    if (fleetApNeedsAnswer(node)) g_fleetApAnswer.store(true);
}

static bool fleetSendAp() {
    if (!g_selfApMacValid) return false;
    return sendToSerial1(getNodeId() + ": FLEET_AP:" + macStr(g_selfApMac), true);
}

static uint32_t s_fleetApDue = 0;
static uint32_t s_fleetApSent = 0;

void fleetApStart() {
    s_fleetApDue = millis() + 10000 + fleetJitterMs();
    s_fleetApSent = millis();
}

void fleetApPump(uint32_t now) {
        if (meshEnabled && now - s_fleetApSent >= FLEET_AP_ANSWER_MS && g_fleetApAnswer.exchange(false))
            s_fleetApDue = now + fleetJitterMs();
        if (meshEnabled && (int32_t)(now - s_fleetApDue) >= 0) {
            const bool apSent = fleetSendAp();
            if (apSent) {
                g_fleetApAnswer.store(false);
                g_fleetApSentMs.store(now | 1);
            }
            s_fleetApDue = now + (apSent ? FLEET_ANNOUNCE_MS + fleetJitterMs() : 15000);
            s_fleetApSent = now;
        }
}

String meshradio_getJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    uint32_t now = millis();
    String out = "[";
    bool first = true;
    for (const auto &kv : g_meshRadio) {
        if (!first) out += ",";
        first = false;
        out += "{\"mac\":\"" + macStr(kv.second.mac) + "\"" +
               ",\"type\":\"" + (kv.second.kind == 1 ? "Meshtastic" : "MeshCore") + "\"" +
               ",\"name\":\"" + jsonEscape(String(kv.second.name)) + "\"" +
               ",\"seen\":" + String((unsigned)kv.second.seen) +
               ",\"last_rssi\":" + String(kv.second.lastRssi) +
               ",\"best_rssi\":" + String(kv.second.bestRssi) +
               ",\"first\":" + String(kv.second.firstSeen) +
               ",\"last\":" + String(kv.second.lastSeen) +
               ",\"ago_ms\":" + String((unsigned)(now - kv.second.lastSeen)) +
               ",\"known\":" + (kv.second.known ? "true" : "false") + "}";
    }
    out += "]";
    return out;
}
void meshradio_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_meshRadio.clear();
}

String tof_getPeersJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_tofPeers) {
        if (!first) out += ",";
        first = false;
        out += "{\"node\":\"" + String(kv.second.nodeId) + "\"" +
               ",\"last_rtt_us\":" + String((unsigned long)kv.second.lastRttUs) +
               ",\"best_rtt_us\":" + String((unsigned long)kv.second.bestRttUs) +
               ",\"avg_rtt_us\":" + String((unsigned long)kv.second.avgRttUs) +
               ",\"samples\":" + String(kv.second.samples) +
               ",\"est_dist_m\":" + String(kv.second.estDistanceM) +
               ",\"last\":" + String(kv.second.lastSeen) + "}";
    }
    out += "]";
    return out;
}
void tof_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_tofPeers.clear();
    g_tofPending.clear();
}

String tsf_getSkewJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (const auto &kv : g_apBaseline) {
        const ApBaseline &b = kv.second;
        if (b.chanA == 0) continue;
        if (!first) out += ",";
        first = false;
        uint8_t bssid[6];
        unpackMac(kv.first, bssid);
        out += "{\"bssid\":\"" + macStr(bssid) + "\"" +
               ",\"ssid\":\"" + jsonEscape(String(b.ssid)) + "\"" +
               ",\"chan_a\":" + String((unsigned)b.chanA) +
               ",\"chan_b\":" + String((unsigned)b.chanB) +
               ",\"chan_a_ms\":" + String(b.chanAMs) +
               ",\"chan_b_ms\":" + String(b.chanBMs) +
               ",\"last\":" + String(b.lastSeen) + "}";
    }
    out += "]";
    return out;
}
void tsf_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    for (auto &kv : g_apBaseline) {
        kv.second.chanA = kv.second.chanB = 0;
        kv.second.chanAMs = kv.second.chanBMs = 0;
        kv.second.lastMultichEmitMs = 0;
    }
}

void karma_setEnabled(bool on) { g_karmaEnabled.store(on); }
bool karma_isEnabled() { return g_karmaEnabled.load(); }

String karma_getJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_karma) {
        if (!first) out += ",";
        first = false;
        out += "{\"bssid\":\"" + macStr(kv.second.bssid) + "\"" +
               ",\"distinct_ssids\":" + String((unsigned)kv.second.distinctSsids) +
               ",\"bait_emitted\":" + String(kv.second.baitEmitted ? "true" : "false") +
               ",\"confirmed\":" + String(kv.second.confirmed ? "true" : "false") +
               ",\"last_ssid\":\"" + jsonEscape(String(kv.second.lastSsid)) + "\"" +
               ",\"first\":" + String(kv.second.firstSseen) +
               ",\"last\":" + String(kv.second.lastSeen) + "}";
    }
    out += "]";
    return out;
}
void karma_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_karma.clear();
    g_karmaSsids.clear();
    g_baitSsids.clear();
}

String pwnagotchi_getJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (const auto &kv : g_pwna) {
        if (!first) out += ",";
        first = false;
        out += "{\"bssid\":\"" + macStr(kv.second.bssid) + "\"" +
               ",\"observations\":" + String(kv.second.observations) +
               ",\"last_rssi\":" + String(kv.second.lastRssi) +
               ",\"best_rssi\":" + String(kv.second.bestRssi) +
               ",\"first\":" + String(kv.second.firstSeen) +
               ",\"last\":" + String(kv.second.lastSeen) +
               ",\"snippet\":\"" + jsonEscape(String(kv.second.snippet)) + "\"}";
    }
    out += "]";
    return out;
}
void pwnagotchi_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_pwna.clear();
}

String attacker_getActiveHuntsJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_hunts) {
        if (!first) out += ",";
        first = false;
        out += "{\"mac\":\"" + macStr(kv.second.mac) +
               "\",\"type\":\"" + String(kv.second.attackType) +
               "\",\"started\":" + String(kv.second.startedAt) +
               ",\"last_kick\":" + String(kv.second.lastKick) + "}";
    }
    out += "]";
    return out;
}
void attacker_clearHunts() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_hunts.clear();
}
void attacker_setCooldown(uint32_t ms) { g_huntCooldown.store(ms); }

String hshk_getReconJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_hshk) {
        if (!first) out += ",";
        first = false;
        out += "{\"bssid\":\"" + macStr(kv.second.bssid) +
               "\",\"sta\":\"" + macStr(kv.second.sta) +
               "\",\"seen_mask\":" + String((unsigned)kv.second.seenMask) +
               ",\"complete\":" + String(kv.second.seenMask == 0x0F ? "true" : "false") +
               ",\"krack_events\":" + String((unsigned)kv.second.krackEvents) +
               ",\"first\":" + String(kv.second.firstSeen) +
               ",\"last\":" + String(kv.second.lastSeen) +
               ",\"frags\":[";
        bool ff = true;
        for (auto &f : kv.second.fragments) {
            if (!ff) out += ",";
            ff = false;
            out += "{\"msg\":" + String(f.msgNum) +
                   ",\"rc\":" + String((unsigned long)f.replayCtr) +
                   ",\"rssi\":" + String(f.rssi) +
                   ",\"node\":\"" + String(f.nodeId) + "\"" +
                   ",\"ts\":" + String(f.ts) + "}";
        }
        out += "]}";
    }
    out += "]";
    return out;
}
void hshk_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_hshk.clear();
    g_krackEvents.store(0);
}
uint32_t hshk_krackEvents() { return g_krackEvents.load(); }

void pg_clear() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_pgGraph.clear();
}
String pg_getGraphJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_pgGraph) {
        if (!first) out += ",";
        first = false;
        out += "{\"hash\":" + String(kv.second.hash) +
               ",\"local\":\"" + String(kv.second.localTrackId) + "\"" +
               ",\"best_rssi\":" + String(kv.second.bestRssi) +
               ",\"sightings\":" + String((unsigned)kv.second.sightingCount) +
               ",\"first\":" + String(kv.second.firstSeen) +
               ",\"last\":" + String(kv.second.lastSeen) +
               ",\"nodes\":[";
        bool fn = true;
        for (auto &n : kv.second.nodes) {
            if (!fn) out += ",";
            fn = false;
            out += "{\"node\":\"" + n.nodeId + "\",\"rssi\":" + String(n.rssi) +
                   ",\"ts\":" + String(n.ts) + "}";
        }
        out += "]}";
    }
    out += "]";
    return out;
}

} // namespace ah_detect

void detect_persistTunables();

void tof_ping(const char *n)                 { ah_detect::tof_ping(n); }
void tof_broadcastPing()                     { ah_detect::tof_broadcastPing(); }
String tof_getPeersJson()                    { return ah_detect::tof_getPeersJson(); }
void tof_clear()                             { ah_detect::tof_clear(); }
String tsf_getSkewJson()                     { return ah_detect::tsf_getSkewJson(); }
void tsf_clear()                             { ah_detect::tsf_clear(); }
void karma_setEnabled(bool on)               { ah_detect::karma_setEnabled(on); detect_persistTunables(); }
bool karma_isEnabled()                       { return ah_detect::karma_isEnabled(); }
String karma_getJson()                       { return ah_detect::karma_getJson(); }
void karma_clear()                           { ah_detect::karma_clear(); }
String pwnagotchi_getJson()                  { return ah_detect::pwnagotchi_getJson(); }
void pwnagotchi_clear()                      { ah_detect::pwnagotchi_clear(); }
String meshradio_getJson()                   { return ah_detect::meshradio_getJson(); }
void meshradio_clear()                       { ah_detect::meshradio_clear(); }
String attacker_getActiveHuntsJson()         { return ah_detect::attacker_getActiveHuntsJson(); }
void attacker_clearHunts()                   { ah_detect::attacker_clearHunts(); }
void attacker_setCooldown(uint32_t ms)       { ah_detect::attacker_setCooldown(ms); detect_persistTunables(); }
String hshk_getReconJson()                   { return ah_detect::hshk_getReconJson(); }
void hshk_clear()                            { ah_detect::hshk_clear(); }
uint32_t hshk_krackEvents()                  { return ah_detect::hshk_krackEvents(); }
String pg_getGraphJson()                     { return ah_detect::pg_getGraphJson(); }
void pg_clear()                              { ah_detect::pg_clear(); }

using namespace ah_detect;

void quorum_setRequired(const String &type, uint8_t n) {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_quorumRequired[type] = n;
}

namespace {
    struct SoftApDeauthState {
        uint32_t winStartMs;
        uint16_t count;
        bool alerted;
    } g_softApDeauth = {0, 0, false};
    static std::recursive_mutex g_softApMtx;
    static constexpr uint32_t SOFTAP_DEAUTH_WIN_MS = 10000;
    static constexpr uint16_t SOFTAP_DEAUTH_THRESH = 3;
    struct SoftApProbeState {
        PsramMap<uint64_t, uint16_t> srcCounts;
        uint32_t winStartMs{};
        bool alerted{};
    } g_softApProbe;
    static constexpr uint32_t SOFTAP_PROBE_WIN_MS = 10000;
    static constexpr uint16_t SOFTAP_PROBE_DISTINCT = 20;
}

void detect_onSoftApDisconnect(const uint8_t *clientMac, uint8_t reasonCode) {
    if (!clientMac) return;
    uint32_t now = millis();
    std::lock_guard<std::recursive_mutex> lk(g_softApMtx);
    if ((now - g_softApDeauth.winStartMs) > SOFTAP_DEAUTH_WIN_MS) {
        g_softApDeauth.winStartMs = now;
        g_softApDeauth.count = 0;
        g_softApDeauth.alerted = false;
    }
    g_softApDeauth.count++;
    Serial.printf("[AP] STA disconnect mac=%02X:%02X:%02X:%02X:%02X:%02X reason=%u count=%u/%ums\n",
                  clientMac[0],clientMac[1],clientMac[2],clientMac[3],clientMac[4],clientMac[5],
                  reasonCode, g_softApDeauth.count, (unsigned)(now - g_softApDeauth.winStartMs));
    uint32_t lastDeauthMs = g_lastRealDeauthMs.load();
    bool deauthFrameSeen = lastDeauthMs != 0 && (now - lastDeauthMs) < 3000;
    bool scanChurn = ah_detect::g_sentinelScanMode.load();   // hopping self-disconnects clients, not an attack
    uint32_t forgedMs = ah_detect::g_lastForgedDeauthMs.load();
    bool forgedSeen = forgedMs != 0 && (now - forgedMs) < 3000;
    if (!g_softApDeauth.alerted && (!scanChurn || forgedSeen) && g_softApDeauth.count >= SOFTAP_DEAUTH_THRESH && deauthFrameSeen) {
        g_softApDeauth.alerted = true;
        char mc[18];
        snprintf(mc, sizeof(mc), "%02X:%02X:%02X:%02X:%02X:%02X",
                 clientMac[0],clientMac[1],clientMac[2],clientMac[3],clientMac[4],clientMac[5]);
        String body = String("DEAUTH_AP_TARGETED:") + mc + ":" + String(reasonCode) + ":" + String(g_softApDeauth.count);
        Serial.printf("[DETECT] %s (AP under deauth - %u disconnects in %ums)\n",
                      body.c_str(), g_softApDeauth.count, (unsigned)(now - g_softApDeauth.winStartMs));
        ah_detect::LastDeauthFrame lf;
        portENTER_CRITICAL(&ah_detect::g_lastRealDeauthMux);
        lf = ah_detect::g_lastRealDeauth;
        portEXIT_CRITICAL(&ah_detect::g_lastRealDeauthMux);
        String ev = String("{\"reason\":\"DEAUTH_AP_TARGETED\",\"client\":\"") + mc +
                    "\",\"disconnect_reason\":" + String(reasonCode) +
                    ",\"count\":" + String(g_softApDeauth.count) +
                    ",\"win_ms\":" + String(now - g_softApDeauth.winStartMs) +
                    ",\"forged_seen\":" + String(forgedSeen ? "true" : "false") +
                    ",\"deauth_frame\":{\"ms_before\":" + String(now - lastDeauthMs) +
                    ",\"src\":\"" + ah_detect::macStr(lf.src) + "\",\"dst\":\"" + ah_detect::macStr(lf.dst) +
                    "\",\"bssid\":\"" + ah_detect::macStr(lf.bssid) + "\",\"type\":\"" +
                    (lf.subtype == 0x0A ? "disassoc" : "deauth") + "\",\"reason\":" + String((unsigned)lf.reason) +
                    ",\"rssi\":" + String((int)lf.rssi) + ",\"ch\":" + String((unsigned)lf.ch) + "}}";
        Serial.println("[DETECT] DEAUTH_AP_TARGETED evidence " + ev);
        ::detect_logIncident(body, nullptr, ev);
        if (meshEnabled && (sentinel_isRunning() || deauthDetectionEnabled.load()) && g_meshDeauth.load()) {
            sendToSerial1(getNodeId() + ": " + body, true);
        }
        logEventToSD("/deauth_ap.jsonl", ah_detect::evClose(ev, now));
    }
}

struct ApClientInfo { uint32_t firstSeen; uint32_t lastSeen; uint32_t assocCount; };
static PsramMap<uint64_t, ApClientInfo> g_apClients;

void detect_onSoftApConnect(const uint8_t *clientMac) {
    if (!clientMac) return;
    uint32_t now = millis();
    std::lock_guard<std::recursive_mutex> lk(g_softApMtx);
    uint64_t k = packMac(clientMac);
    if (g_apClients.find(k) == g_apClients.end() && g_apClients.size() >= 64) {
        uint32_t oldest = UINT32_MAX; uint64_t ok = 0;
        for (const auto &kv : g_apClients) if (kv.second.lastSeen < oldest) { oldest = kv.second.lastSeen; ok = kv.first; }
        if (ok) g_apClients.erase(ok);
    }
    auto &c = g_apClients[k];
    if (c.firstSeen == 0) c.firstSeen = now;
    c.lastSeen = now; c.assocCount++;
    Serial.printf("[AP] client associated mac=%02X:%02X:%02X:%02X:%02X:%02X (assoc #%u)\n",
                  clientMac[0],clientMac[1],clientMac[2],clientMac[3],clientMac[4],clientMac[5],
                  (unsigned)c.assocCount);
}

String detect_getApClientsJson() {
    std::lock_guard<std::recursive_mutex> lk(g_softApMtx);
    uint32_t now = millis();
    String out = "[";
    bool first = true;
    for (auto &kv : g_apClients) {
        uint8_t m[6]; unpackMac(kv.first, m);
        char mc[18];
        snprintf(mc, sizeof(mc), "%02X:%02X:%02X:%02X:%02X:%02X", m[0],m[1],m[2],m[3],m[4],m[5]);
        if (!first) out += ","; first = false;
        out += String("{\"mac\":\"") + mc + "\",\"assoc\":" + String(kv.second.assocCount) +
               ",\"first_ms_ago\":" + String(now - kv.second.firstSeen) +
               ",\"last_ms_ago\":" + String(now - kv.second.lastSeen) + "}";
    }
    out += "]";
    return out;
}

void detect_onSoftApProbeReq(const uint8_t *srcMac, int8_t rssi) {
    if (!srcMac) return;
    uint32_t now = millis();
    std::lock_guard<std::recursive_mutex> lk(g_softApMtx);
    if ((now - g_softApProbe.winStartMs) > SOFTAP_PROBE_WIN_MS) {
        g_softApProbe.srcCounts.clear();
        g_softApProbe.winStartMs = now;
        g_softApProbe.alerted = false;
    }
    uint64_t k = ((uint64_t)srcMac[0]<<40)|((uint64_t)srcMac[1]<<32)|
                 ((uint64_t)srcMac[2]<<24)|((uint64_t)srcMac[3]<<16)|
                 ((uint64_t)srcMac[4]<<8)|(uint64_t)srcMac[5];
    g_softApProbe.srcCounts[k]++;
    if (!g_softApProbe.alerted && g_softApProbe.srcCounts.size() >= SOFTAP_PROBE_DISTINCT) {
        g_softApProbe.alerted = true;
        Serial.printf("[DETECT] PROBE_FLOOD_AP distinct=%u in %ums rssi=%d\n",
                      (unsigned)g_softApProbe.srcCounts.size(),
                      (unsigned)(now - g_softApProbe.winStartMs), (int)rssi);
        String ev = String("{\"reason\":\"PROBE_FLOOD_AP\",") + ah_detect::evSrcCounts(g_softApProbe.srcCounts) +
                    ",\"win_ms\":" + String(now - g_softApProbe.winStartMs) + ",\"rssi\":" + String((int)rssi) + "}";
        Serial.println("[DETECT] PROBE_FLOOD_AP evidence " + ev);
        ::detect_logIncident(String("PROBE_FLOOD_AP:") + String((unsigned)g_softApProbe.srcCounts.size()) +
                             ":" + String((int)rssi), nullptr, ev);
        if (meshEnabled && sentinel_isRunning() && g_meshProbeFlood.load()) {
            sendToSerial1(getNodeId() + ": PROBE_FLOOD_AP:" + String((unsigned)g_softApProbe.srcCounts.size()) +
                          ":" + String((int)rssi), true);
        }
        logEventToSD("/probe_ap.jsonl", ah_detect::evClose(ev, now));
    }
}

void detect_setVerbose(bool on) { g_detectVerbose.store(on); }

String detect_getBloomStatsJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    size_t localPop = 0, nbrPop = 0;
    for (size_t i = 0; i < BloomFilter::BYTES; ++i) {
        for (int b = 0; b < 8; ++b) {
            if (g_localBloom.data()[i] & (1 << b)) localPop++;
            if (g_neighborBloom.data()[i] & (1 << b)) nbrPop++;
        }
    }
    return String("{\"local_bits_set\":") + String((unsigned)localPop) +
           ",\"neighbor_bits_set\":" + String((unsigned)nbrPop) +
           ",\"capacity_bits\":" + String((unsigned)BloomFilter::BITS) + "}";
}

String detect_getRidClaimsJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_ridClaims) {
        if (!first) out += ",";
        first = false;
        out += "{\"uav_id\":\"" + jsonEscape(String(kv.second.uavId)) + "\"";
        out += ",\"claim_lat\":" + String(kv.second.lat, 6);
        out += ",\"claim_lon\":" + String(kv.second.lon, 6);
        out += ",\"alt\":" + String(kv.second.alt, 1);
        out += ",\"verified\":" + String(kv.second.verified ? "true" : "false");
        out += ",\"insufficient\":" + String(kv.second.insufficient ? "true" : "false");
        out += ",\"rxs\":[";
        bool firstRx = true;
        for (auto &rx : kv.second.rxs) {
            if (!firstRx) out += ",";
            firstRx = false;
            out += "{\"node\":\"" + jsonEscape(rx.nodeId) + "\",\"rssi\":" + String(rx.rssi) +
                   ",\"lat\":" + String(rx.nodeLat, 6) +
                   ",\"lon\":" + String(rx.nodeLon, 6) +
                   ",\"gps\":" + String(rx.hasGps ? "true" : "false") + "}";
        }
        out += "]}";
    }
    out += "]";
    return out;
}

String detect_getReconJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "[";
    bool first = true;
    for (auto &kv : g_recon) {
        if (!first) out += ",";
        first = false;
        out += "{\"id\":\"" + String(kv.second.identityId) + "\"";
        out += ",\"score\":" + String(kv.second.score);
        out += ",\"reasons\":\"" + String(kv.second.reasons) + "\"";
        out += ",\"ts\":" + String(kv.second.ts) + "}";
    }
    out += "]";
    return out;
}
void detect_clearRecon() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_recon.clear();
}

bool ppsLocked() { return g_ppsLocked.load(); }
uint32_t ppsLastEdgeMicros() { return g_ppsLastEdge; }

template<class V, class Fmt>
static String jsonlOf(const PsramVec<V> &v, Fmt fmt) {
    String out;
    for (auto &x : v) { out += fmt(x); out += "\n"; }
    return out;
}

String detect_getPmkidJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_pmkidLog, [](const PmkidHarvestEvent &e){
        return String("{\"src\":\"") + macStr(e.srcMac) + "\",\"bssid\":\"" + macStr(e.bssid) +
               "\",\"rssi\":" + String(e.rssi) + ",\"ch\":" + String(e.channel) +
               ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getEvilTwinJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_evilTwinLog, [](const EvilTwinEvent &e){
        return String("{\"bssid\":\"") + macStr(e.bssid) + "\",\"ssid\":\"" + jsonEscape(String(e.ssid)) +
               "\",\"reason\":\"" + e.reason +
               "\",\"new_bi\":" + String(e.newBeaconInt) +
               ",\"rssi\":" + String(e.rssi) + ",\"ch\":" + String(e.channel) +
               ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getSsidConfusionJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_ssidConfusionLog, [](const SsidConfusionEvent &e){
        return String("{\"bssid\":\"") + macStr(e.bssid) + "\",\"beacon\":\"" + jsonEscape(String(e.beaconSsid)) +
               "\",\"resp\":\"" + jsonEscape(String(e.respSsid)) + "\",\"rssi\":" + String(e.rssi) +
               ",\"ch\":" + String(e.channel) + ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getSaeDosJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_saeDosLog, [](const SaeDosEvent &e){
        return String("{\"bssid\":\"") + macStr(e.bssid) +
               "\",\"unmatched\":" + String(e.unmatchedCommits) +
               ",\"rssi\":" + String(e.rssi) + ",\"ch\":" + String(e.channel) +
               ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getOweAbuseJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_oweAbuseLog, [](const OweAbuseEvent &e){
        return String("{\"open\":\"") + macStr(e.openBssid) + "\",\"owe\":\"" + macStr(e.oweBssid) +
               "\",\"ssid\":\"" + jsonEscape(String(e.ssid)) + "\",\"rssi\":" + String(e.rssi) +
               ",\"ch\":" + String(e.channel) + ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getFragAttackJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_fragLog, [](const FragAttackEvent &e){
        return String("{\"src\":\"") + macStr(e.srcMac) + "\",\"tid\":" + String(e.tid) +
               ",\"reason\":\"" + e.reason +
               "\",\"last_pn\":" + String(e.lastPN) + ",\"obs_pn\":" + String(e.observedPN) +
               ",\"rssi\":" + String(e.rssi) + ",\"ch\":" + String(e.channel) +
               ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getBleMalformedJsonl() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return jsonlOf(g_bleMalformedLog, [](const BleMalformedEvent &e){
        return String("{\"addr\":\"") + macStr(e.addr) +
               "\",\"reason\":\"" + e.reason + "\",\"len\":" + String(e.payloadLen) +
               ",\"rssi\":" + String(e.rssi) + ",\"ts\":" + String(e.ts) + "}";
    });
}
String detect_getQuorumStatusJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = "{\"required\":{";
    bool first = true;
    for (auto &kv : g_quorumRequired) {
        if (!first) out += ",";
        first = false;
        out += "\"" + kv.first + "\":" + String((unsigned)kv.second);
    }
    out += "},\"candidates\":[";
    first = true;
    for (auto &kv : g_alerts) {
        if (!first) out += ",";
        first = false;
        out += "{\"type\":\"" + kv.second.type +
               "\",\"key\":\"" + kv.second.key +
               "\",\"nodes\":" + String((unsigned)kv.second.reports.size()) +
               ",\"fired\":" + String(kv.second.fired ? "true" : "false") + "}";
    }
    out += "]}";
    return out;
}

String detect_getHealthJson() {
    UBaseType_t framesQ = detectFrameQueue ? uxQueueMessagesWaiting(detectFrameQueue) : 0;
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String j = "{";
    j += "\"uptime_ms\":" + String(millis());
    j += ",\"heap_free\":" + String((unsigned long)ESP.getFreeHeap());
    j += ",\"heap_min\":" + String((unsigned long)ESP.getMinFreeHeap());
    j += ",\"psram_free\":" + String((unsigned long)ESP.getFreePsram());
    j += ",\"queues\":{\"frame\":" + String((unsigned)framesQ) + "}";
    j += ",\"drops\":{\"wifi\":" + String(g_droppedWifi.load()) +
         ",\"ble\":" + String(g_droppedBle.load()) +
         ",\"mesh_gated\":" + String(g_meshGated.load()) + "}";
    j += ",\"state\":{\"ap_baseline\":" + String((unsigned)g_apBaseline.size()) +
         ",\"pmkid_bursts\":" + String((unsigned)g_pmkidBursts.size()) +
         ",\"sae_counters\":" + String((unsigned)g_saeCounters.size()) +
         ",\"frag_msdu\":" + String((unsigned)g_fragMsdu.size()) +
         ",\"hshk\":" + String((unsigned)g_hshk.size()) +
         ",\"hunts\":" + String((unsigned)g_hunts.size()) +
         ",\"pwna\":" + String((unsigned)g_pwna.size()) +
         ",\"meshradio\":" + String((unsigned)g_meshRadio.size()) +
         ",\"karma\":" + String((unsigned)g_karma.size()) +
         ",\"recon\":" + String((unsigned)g_recon.size()) +
         ",\"alerts\":" + String((unsigned)g_alerts.size()) +
         ",\"tof_peers\":" + String((unsigned)g_tofPeers.size()) +
         ",\"pg_graph\":" + String((unsigned)g_pgGraph.size()) +
         ",\"rid_claims\":" + String((unsigned)g_ridClaims.size()) +
         ",\"probe_flood\":" + String((unsigned)g_probeFlood.size()) +
         ",\"probe_behave\":" + String((unsigned)g_probeBehave.size()) +
         ",\"assoc_sleep\":" + String((unsigned)g_assocSleep.size()) +
         ",\"beacon_forge\":" + String((unsigned)g_beaconForgeFired.size()) + "}";
    j += ",\"counters\":{\"krack_events\":" + String(g_krackEvents.load()) + "}";
    j += ",\"pps_locked\":" + String(g_ppsLocked.load() ? "true" : "false");
    j += ",\"karma_enabled\":" + String(g_karmaEnabled.load() ? "true" : "false");
    j += "}";
    return j;
}

static PsramMap<String, uint32_t> g_sessionMarkLines;
static uint32_t g_sessionMarkMs = 0;
static bool g_sessionMarked = false;

static uint32_t countLinesSD(const char *path) {
    if (!SafeSD::exists(path)) return 0;
    fs::File f = SafeSD::open(path, FILE_READ);
    if (!f) return 0;
    uint32_t lines = 0;
    uint8_t buf[512];
    while (true) {
        size_t n = SafeSD::read(f, buf, sizeof(buf));
        if (n == 0) break;
        for (size_t i = 0; i < n; ++i) if (buf[i] == '\n') lines++;
    }
    f.close();
    return lines;
}

void detect_clearSession() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    g_sessionMarkLines.clear();
    for (size_t i = 0; i < kDetectLogCount; ++i) {
        g_sessionMarkLines[String(kDetectLogs[i])] = countLinesSD(kDetectLogs[i]);
    }
    g_sessionMarkMs = millis();
    g_sessionMarked = true;
}

String detect_getSessionJson() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    String out = String("{\"marked\":") + (g_sessionMarked ? "true" : "false") +
                 ",\"ms\":" + String(g_sessionMarkMs) + ",\"logs\":{";
    bool first = true;
    for (const auto &kv : g_sessionMarkLines) {
        if (!first) out += ",";
        first = false;
        out += "\"" + kv.first + "\":" + String(kv.second);
    }
    out += "}}";
    return out;
}

void detect_sessionMarksReset() {
    g_sessionMarkLines.clear();
    g_sessionMarkMs = 0;
    g_sessionMarked = false;
}
