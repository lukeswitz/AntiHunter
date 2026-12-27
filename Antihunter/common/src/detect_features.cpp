// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// detect_features.cpp - feature detectors (ToF/TSF/KARMA/Pwnagotchi/trilat/handshake/AirTag/BLE-rotation/probe-graph/persistence/incidents)
// extracted from detect.cpp; part of namespace ah_detect.
#include "detect.h"
#include "hardware.h"
#include "ah_network.h"
#include "scanner.h"
#include "baseline.h"
#include "drone_detector.h"
#include "main.h"
#include "triangulation.h"
#include "pcap.h"
#include "cache_shed.h"
#include <SD.h>
#include <esp_timer.h>
#include <esp_attr.h>
#include <esp_wifi.h>
#include <esp_wifi_types.h>
#include <esp_event.h>
#include <esp_netif.h>
#include <driver/gpio.h>
#include <math.h>
#include "ah_json.h"
#include <Preferences.h>
#include <algorithm>
#include <numeric>
#include <deque>
#include "detect_internal.h"

extern std::atomic<bool> g_detectVerbose;

extern std::atomic<bool> scanning;
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;

namespace ah_detect {

// =============================================================================
// Feature 12: Inter-node ToF / link-quality via mesh ping
// =============================================================================
// struct TofPendingPing now in detect_internal.h
PsramMap<String, TofPeer> g_tofPeers;
PsramVec<TofPendingPing> g_tofPending;
static constexpr size_t MAX_TOF_PEERS   = 32;

void tof_processPing(const String &fromNode, uint32_t seq, uint64_t theirTxUs) {
    if (!meshEnabled) return;
    uint64_t rxUs = getDisciplinedMicros();
    char buf[176];
    snprintf(buf, sizeof(buf), "%s: TOF_PONG:%s:%u:%llu:%llu",
             getNodeId().c_str(), fromNode.c_str(), (unsigned)seq,
             (unsigned long long)theirTxUs,
             (unsigned long long)rxUs);
    sendToSerial1(String(buf), true);
}

void tof_processPong(const String &fromNode, uint32_t seqHint, uint64_t origTxEcho, uint64_t theirRxUs) {
    uint64_t rxUs = getDisciplinedMicros();
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    uint64_t origTxUs = 0;
    bool matched = false;
    for (auto it = g_tofPending.begin(); it != g_tofPending.end(); ) {
        if (rxUs - it->txUs > 5000000ULL) { it = g_tofPending.erase(it); continue; }
        if (it->seqId == seqHint &&
            (String(it->target) == fromNode || String(it->target) == "*")) {
            origTxUs = it->txUs;
            g_tofPending.erase(it);
            matched = true;
            break;
        }
        ++it;
    }
    if (!matched) return;
    if (origTxEcho != 0 && origTxEcho != origTxUs) return;
    uint64_t totalRtt = rxUs - origTxUs;
    uint64_t netRtt = totalRtt;
    if (theirRxUs > origTxEcho && origTxEcho > 0) {
        uint64_t remoteProc = theirRxUs - origTxEcho;
        if (remoteProc < totalRtt) netRtt = totalRtt - remoteProc;
    }

    auto pit = g_tofPeers.find(fromNode);
    if (pit == g_tofPeers.end()) {
        if (g_tofPeers.size() >= MAX_TOF_PEERS) {
            String oldestKey;
            uint32_t oldestT = UINT32_MAX;
            for (const auto &kv : g_tofPeers) if (kv.second.lastSeen < oldestT) { oldestT = kv.second.lastSeen; oldestKey = kv.first; }
            if (oldestKey.length()) g_tofPeers.erase(oldestKey);
        }
        TofPeer np{};
        strncpy(np.nodeId, fromNode.c_str(), sizeof(np.nodeId) - 1);
        np.bestRttUs = netRtt;
        np.avgRttUs = netRtt;
        np.lastRttUs = netRtt;
        np.samples = 1;
        np.lastSeen = millis();
        np.estDistanceM = -1;
        g_tofPeers[fromNode] = np;
        return;
    }
    TofPeer &peer = pit->second;
    if (netRtt < peer.bestRttUs) peer.bestRttUs = netRtt;
    peer.avgRttUs = (peer.avgRttUs * 7 + netRtt) / 8;
    peer.lastRttUs = netRtt;
    peer.samples++;
    peer.lastSeen = millis();
    peer.estDistanceM = -1;
}

size_t tof_peerCount() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g_tofPeers.size();
}

// =============================================================================
// Feature 10/11: TSF clock-skew fingerprint
// =============================================================================
// Evil-twin via channel multiplicity: same BSSID on >=2 channels (scan mode) =
// two radios. Tracked inline in g_apBaseline (chanA/chanB). Replaced the
// unreliable, attacker-spoofable clock-skew approach. JSON reports per-BSSID
// channel observations.
size_t tsf_count() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return std::count_if(g_apBaseline.begin(), g_apBaseline.end(),
        [](const auto &kv) { return kv.second.chanA != 0; });
}

// =============================================================================
// Feature 9: Reactive KARMA probe-bait
// =============================================================================
PsramMap<uint64_t, KarmaCandidate> g_karma;
PsramMap<uint64_t, KarmaSsids> g_karmaSsids;
PsramVec<String> g_baitSsids;
// g_karmaEnabled declared earlier
static constexpr uint8_t  KARMA_DISTINCT_THRESHOLD = 2;
static constexpr uint32_t KARMA_WINDOW_MS = 60000;
static constexpr size_t   MAX_KARMA = 64;
static constexpr size_t   MAX_BAIT  = 8;

static const uint8_t kProbeReqHeader[24] = {
    0x40, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x00
};
static const uint8_t kSupportedRates[10] = {
    0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24
};

void karmaEmitBait(const uint8_t *targetBssid) {
    static const char kSsidChars[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    char ssid[33];
    size_t ssidLen = 8 + (esp_random() % 9);
    for (size_t i = 0; i < ssidLen; ++i) ssid[i] = kSsidChars[esp_random() % (sizeof(kSsidChars) - 1)];
    ssid[ssidLen] = '\0';

    uint8_t frame[24 + 2 + 32 + sizeof(kSupportedRates)];
    memcpy(frame, kProbeReqHeader, 24);
    esp_fill_random(frame + 10, 6);
    frame[10] = (uint8_t)((frame[10] & 0xFE) | 0x02);
    uint16_t seqCtl = (uint16_t)((esp_random() & 0x0FFF) << 4);
    frame[22] = (uint8_t)(seqCtl & 0xFF);
    frame[23] = (uint8_t)(seqCtl >> 8);
    frame[24] = 0x00;
    frame[25] = (uint8_t)ssidLen;
    memcpy(frame + 26, ssid, ssidLen);
    memcpy(frame + 26 + ssidLen, kSupportedRates, sizeof(kSupportedRates));
    size_t total = 26 + ssidLen + sizeof(kSupportedRates);

    wifi_mode_t wmode = WIFI_MODE_NULL;
    wifi_interface_t txif = (esp_wifi_get_mode(&wmode) == ESP_OK && wmode == WIFI_MODE_STA) ? WIFI_IF_STA : WIFI_IF_AP;
    esp_err_t err = esp_wifi_80211_tx(txif, frame, total, false);
    (void)err;

    {
        std::lock_guard<std::recursive_mutex> lk(g_mtx);
        if (g_baitSsids.size() >= MAX_BAIT) g_baitSsids.erase(g_baitSsids.begin());
        g_baitSsids.push_back(String(ssid));
    }
    (void)targetBssid;
}

void karma_init() {}

void karma_observeProbeResp(const uint8_t *bssid, const char *ssid, int8_t rssi) {
    if (!g_karmaEnabled.load() || !bssid || !ssid || ssid[0] == 0) return;
    if (::g_detectVerbose.load()) {
        Serial.printf("[VERIFY-KARMA] probe-resp bssid=%02X:%02X:%02X:%02X:%02X:%02X ssid=\"%s\" rssi=%d\n",
                      bssid[0],bssid[1],bssid[2],bssid[3],bssid[4],bssid[5], ssid, (int)rssi);
    }
    uint64_t k = packMac(bssid);
    uint32_t now = millis();
    std::unique_lock<std::recursive_mutex> lk(g_mtx);
    auto kit = g_karma.find(k);
    if (kit == g_karma.end()) {
        if (g_karma.size() >= MAX_KARMA) {
            uint64_t oldestK = 0; uint32_t oldestT = UINT32_MAX;
            for (const auto &kv : g_karma) if (kv.second.lastSeen < oldestT) { oldestT = kv.second.lastSeen; oldestK = kv.first; }
            g_karma.erase(oldestK);
            g_karmaSsids.erase(oldestK);
        }
        KarmaCandidate nc{};
        memcpy(nc.bssid, bssid, 6);
        nc.firstSseen = now;
        nc.lastSeen = now;
        nc.distinctSsids = 0;
        nc.baitEmitted = false;
        nc.confirmed = false;
        g_karma[k] = nc;
        kit = g_karma.find(k);
    }
    KarmaCandidate &candidate = kit->second;
    KarmaSsids &names = g_karmaSsids[k];
    if (now - candidate.firstSseen > KARMA_WINDOW_MS) {
        names = KarmaSsids{};
        candidate.firstSseen = now;
        candidate.distinctSsids = 0;
        candidate.baitEmitted = false;
    }
    candidate.lastSeen = now;
    strncpy(candidate.lastSsid, ssid, sizeof(candidate.lastSsid) - 1);
    const uint32_t nameKey = (uint32_t)textKey(ssid);
    if (names.seen.size() < UINT8_MAX &&
        std::find(names.seen.begin(), names.seen.end(), nameKey) == names.seen.end()) {
        names.seen.push_back(nameKey);
        if (names.shown.size() < 8) names.shown.push_back(String(ssid));
        candidate.distinctSsids = (uint8_t)names.seen.size();
    }

    bool shouldEmitBait = false;
    uint8_t emitDistinctSsids = 0;
    uint8_t emitBssid[6];
    String kev;
    if (!candidate.baitEmitted && candidate.distinctSsids >= KARMA_DISTINCT_THRESHOLD) {
        candidate.baitEmitted = true;
        shouldEmitBait = true;
        emitDistinctSsids = candidate.distinctSsids;
        memcpy(emitBssid, bssid, 6);
        String list;
        for (const auto &s : names.shown) {
            if (list.length()) list += ",";
            list += String("\"") + jsonEscape(s) + "\"";
        }
        kev = String("{\"reason\":\"KARMA_CAND\",\"bssid\":\"") + macStr(bssid) + "\",\"distinct_ssids\":" +
              String((unsigned)names.seen.size()) + ",\"ssids\":[" + list + "],\"win_ms\":" +
              String((unsigned)(now - candidate.firstSseen)) + ",\"rssi\":" + String((int)rssi) + "}";
    }
    if (shouldEmitBait) {
        lk.unlock();
        karmaEmitBait(emitBssid);
        Serial.printf("[DETECT] KARMA_CAND bssid=%s distinct_ssids=%u\n", macStr(emitBssid).c_str(), (unsigned)emitDistinctSsids);
        Serial.println("[DETECT] KARMA_CAND evidence " + kev);
        ::detect_logIncident(String("KARMA_CAND:") + macStr(emitBssid) + ":" + String(emitDistinctSsids), nullptr, kev);
        if (sentinel_isRunning() && g_meshKarma.load() && meshRateGate("KARMA_CAND_" + macStr(emitBssid), 60000)) {
            sendToSerial1(getNodeId() + ": KARMA_CAND:" + macStr(emitBssid) +
                          ":" + String(emitDistinctSsids), true);
        }
    }
}

bool karma_checkBaitMatch(const char *ssid, const uint8_t *bssid, int8_t rssi) {
    if (!ssid || !bssid) return false;
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    if (std::find(g_baitSsids.begin(), g_baitSsids.end(), String(ssid)) == g_baitSsids.end())
        return false;
    uint64_t k = packMac(bssid);
    auto &cand = g_karma[k];
    if (cand.firstSseen == 0) {
        memcpy(cand.bssid, bssid, 6);
        cand.firstSseen = millis();
    }
    bool wasConfirmed = cand.confirmed;
    cand.confirmed = true;
    cand.lastSeen = millis();
    strncpy(cand.lastSsid, ssid, sizeof(cand.lastSsid) - 1);
    if (!wasConfirmed) {   // emit once per BSSID — karma answers every bait, would storm otherwise
        Serial.printf("[DETECT] KARMA_CONFIRMED bssid=%s ssid=%s rssi=%d\n", macStr(bssid).c_str(), ssid, (int)rssi);
        ::detect_logIncident(String("KARMA_CONFIRMED:") + macStr(bssid) + ":" + String(rssi), nullptr,
                             String("{\"reason\":\"KARMA_CONFIRMED\",\"bssid\":\"") + macStr(bssid) +
                             "\",\"bait_ssid\":\"" + jsonEscape(String(ssid)) + "\",\"rssi\":" + String((int)rssi) + "}");
        if (sentinel_isRunning() && g_meshKarma.load() && meshRateGate("KARMA_CONF_" + macStr(bssid), 30000)) {
            sendToSerial1(getNodeId() + ": KARMA_CONFIRMED:" + macStr(bssid) + ":" + String(rssi), true);
        }
        quorum_addReport("KARMA", macStr(bssid), getNodeId(), rssi);
        attacker_kick(bssid, "KARMA");
    }
    return true;
}

size_t karma_candidateCount() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g_karma.size();
}
size_t karma_confirmedCount() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return std::count_if(g_karma.begin(), g_karma.end(),
        [](const auto &kv) { return kv.second.confirmed; });
}

// =============================================================================
// Feature 7: Pwnagotchi swarm detect
// =============================================================================
static const uint8_t PWNAGOTCHI_ADDR2[6] = {0xDE,0xAD,0xBE,0xEF,0xDE,0xAD};
PsramMap<uint64_t, PwnagotchiSighting> g_pwna;
static constexpr size_t MAX_PWNA = 32;

bool isPwnagotchiBeacon(const uint8_t *frame, uint16_t len) {
    if (len < 36) return false;
    return memcmp(frame + 10, PWNAGOTCHI_ADDR2, 6) == 0;
}

static void pwnagotchiExtractSnippet(const uint8_t *ie, uint16_t ieLen, char *out, size_t outSz) {
    uint16_t off = 0;
    out[0] = 0;
    while (off + 2 <= ieLen) {
        uint8_t tag = ie[off];
        uint8_t len = ie[off + 1];
        if (off + 2 + len > ieLen) break;
        if (tag == 222 && len > 0) {
            size_t n = std::min<size_t>(len, outSz - 1);
            for (size_t i = 0; i < n; ++i) {
                uint8_t c = ie[off + 2 + i];
                out[i] = (c >= 32 && c <= 126) ? (char)c : '.';
            }
            out[n] = 0;
            return;
        }
        off += 2 + len;
    }
}

void pwnagotchiObserve(const uint8_t *bssid, int8_t rssi,
                              const uint8_t *ie, uint16_t ieLen) {
    uint32_t now = millis();
    uint64_t k = packMac(bssid);
    auto sit = g_pwna.find(k);
    if (sit == g_pwna.end()) {
        if (g_pwna.size() >= MAX_PWNA) {
            uint64_t oldestK = 0; uint32_t oldestT = UINT32_MAX;
            for (const auto &kv : g_pwna) if (kv.second.lastSeen < oldestT) { oldestT = kv.second.lastSeen; oldestK = kv.first; }
            g_pwna.erase(oldestK);
        }
        PwnagotchiSighting ns{};
        memcpy(ns.bssid, bssid, 6);
        ns.firstSeen = now;
        ns.bestRssi = rssi;
        g_pwna[k] = ns;
        sit = g_pwna.find(k);
    }
    PwnagotchiSighting &s = sit->second;
    if (rssi > s.bestRssi) s.bestRssi = rssi;
    s.lastRssi = rssi;
    if (s.observations < 65535) s.observations++;
    s.lastSeen = now;
    pwnagotchiExtractSnippet(ie, ieLen, s.snippet, sizeof(s.snippet));

    static CacheMap<uint64_t, uint32_t> s_pwnaEmit;
    auto eit = s_pwnaEmit.find(k);
    if (eit != s_pwnaEmit.end() && (now - eit->second) < 30000) return;
    if (eit == s_pwnaEmit.end()) cacheMakeRoomFor(s_pwnaEmit, now, [](uint32_t t) { return t; });
    s_pwnaEmit[k] = now;

    Serial.printf("[DETECT] PWNAGOTCHI src=%s rssi=%d obs=%u name=%s\n",
                  macStr(bssid).c_str(), (int)rssi, (unsigned)s.observations, s.snippet);
    ::detect_logIncident(String("PWNAGOTCHI:") + macStr(bssid) + ":" + String(rssi), nullptr,
                         String("{\"reason\":\"PWNAGOTCHI\",\"bssid\":\"") + macStr(bssid) + "\",\"name\":\"" +
                         jsonEscape(String(s.snippet)) + "\",\"obs\":" + String((unsigned)s.observations) +
                         ",\"rssi\":" + String((int)rssi) + ",\"best_rssi\":" + String((int)s.bestRssi) + "}");
    if (sentinel_isRunning() && g_meshPwna.load() && meshRateGate("PWNAGOTCHI_" + macStr(bssid), 30000))
        sendToSerial1(getNodeId() + ": PWNAGOTCHI:" + macStr(bssid) + ":" + String(rssi), true);
    quorum_addReport("PWNAGOTCHI", macStr(bssid), getNodeId(), rssi);
    attacker_kick(bssid, "PWNAGOTCHI");
}

size_t pwnagotchi_count() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g_pwna.size();
}

// =============================================================================
// Feature 6: Attacker reverse-trilateration
// =============================================================================
// struct AttackerHunt now in detect_internal.h
PsramMap<uint64_t, AttackerHunt> g_hunts;
std::atomic<uint32_t> g_huntCooldown{60000};
static constexpr size_t MAX_HUNTS = 32;

static std::atomic<uint8_t> g_arPending{0};
static std::atomic<uint32_t> g_arArmedAt{0};
static uint8_t g_arMac[6] = {0};
static char g_arType[24] = {0};
static portMUX_TYPE s_arMux = portMUX_INITIALIZER_UNLOCKED;
static constexpr uint32_t AR_STALE_MS = 900000;

void attack_responseArm(const uint8_t *mac, const char *attackType) {
    const uint8_t mask = (uint8_t)(g_attackRespMask.load() & ~AR_PREEMPT);
    if (mask == 0) return;
    portENTER_CRITICAL(&s_arMux);
    if (mac) memcpy(g_arMac, mac, 6);
    strncpy(g_arType, attackType ? attackType : "?", sizeof(g_arType) - 1);
    g_arType[sizeof(g_arType) - 1] = '\0';
    portEXIT_CRITICAL(&s_arMux);
    g_arPending.store(mask);
    g_arArmedAt.store(millis());
    uint8_t macSnap[6];
    portENTER_CRITICAL(&s_arMux);
    memcpy(macSnap, g_arMac, 6);
    portEXIT_CRITICAL(&s_arMux);
    Serial.printf("[SENTINEL] Attack response armed for %s (mask 0x%02X)\n",
                  macStr(macSnap).c_str(), mask);
}

void attack_responseCancel() {
    if (g_arPending.exchange(0)) Serial.println("[SENTINEL] Attack response canceled");
}

uint8_t attack_responsePending() { return g_arPending.load(); }

void attack_responsePump() {
    uint8_t pending = g_arPending.load();
    if (!pending) return;

    if (millis() - g_arArmedAt.load() > AR_STALE_MS) {
        g_arPending.store(0);
        Serial.println("[SENTINEL] Attack response expired before the radio freed up");
        return;
    }
    if (::scanning.load() || ::workerTaskHandle || ::blueTeamTaskHandle || triangulationBusy()) {
        if (g_attackRespMask.load() & AR_PREEMPT) schedulerYieldRadio("Attack response");
        return;
    }

    const uint8_t bit = (uint8_t)(pending & (uint8_t)(-(int8_t)pending));
    g_arPending.store((uint8_t)(pending & ~bit));

    const char *label = "?";
    uint16_t secs = 60;
    TaskFunction_t fn = nullptr;
    const char *taskName = "arespond";
    uint32_t stack = 12288;

    switch (bit) {
        case AR_PCAP:
            label = "packet capture";
            secs = g_arSecsPcap.load();
            setPcapConfig(PCAP_RADIO_WIFI, PCAP_BAND_24, String(""), 250, false);
            setPcapAutoTriggered(true);
            fn = pcapCaptureTask;
            taskName = "pcap";
            stack = 8192;
            break;
        case AR_DEVICE:
            label = "device discovery";
            secs = g_arSecsDevice.load();
            ::currentScanMode = SCAN_BOTH;
            fn = snifferScanTask;
            taskName = "sniffer";
            break;
        case AR_PROBE:
            label = "probe scan";
            secs = g_arSecsProbe.load();
            ::currentScanMode = SCAN_BOTH;
            fn = probeDetectionTask;
            taskName = "probedet";
            stack = 8192;
            break;
        case AR_DRONE:
            label = "drone RID";
            secs = g_arSecsDrone.load();
            ::currentScanMode = SCAN_BOTH;
            fn = droneDetectorTask;
            taskName = "drone";
            break;
        default:
            return;
    }

    ::stopRequested = false;
    ::scanning = true;
    if (ahCreateTask(fn, taskName, stack,
                     reinterpret_cast<void *>(static_cast<intptr_t>(secs)),
                     1, &::workerTaskHandle, 1, fn == snifferScanTask) != pdPASS) {
        ::scanning = false;
        ::workerTaskHandle = nullptr;
        scanSetCountdown(0, false);
        Serial.printf("[SENTINEL] Attack response %s failed to start\n", label);
        return;
    }
    uint8_t arMacSnap[6]; char arTypeSnap[sizeof(g_arType)];
    portENTER_CRITICAL(&s_arMux);
    memcpy(arMacSnap, g_arMac, 6);
    memcpy(arTypeSnap, g_arType, sizeof(arTypeSnap));
    portEXIT_CRITICAL(&s_arMux);
    Serial.printf("[SENTINEL] Attack response: %s for %us on %s (%s)\n",
                  label, (unsigned)secs, macStr(arMacSnap).c_str(), arTypeSnap);
    ::detect_logIncident(String("ATTACK_RESPONSE:") + macStr(arMacSnap) + ":" + String(label), nullptr);
}

void attacker_kick(const uint8_t *mac, const char *attackType) {
    if (!mac) return;
    const bool trilatOn = g_attackerTrilatEnabled.load();
    if (!trilatOn && (g_attackRespMask.load() & ~AR_PREEMPT) == 0) return;
    uint64_t k = packMac(mac);
    uint32_t now = millis();
    bool startTrilat = false;
    String macS;
    {
        std::lock_guard<std::recursive_mutex> lk(g_mtx);
        auto it = g_hunts.find(k);
        uint32_t cool = g_huntCooldown.load();
        if (it != g_hunts.end() && (now - it->second.lastKick) < cool) return;
        uint32_t priorStartedAt = (it != g_hunts.end()) ? it->second.startedAt : now;
        if (it == g_hunts.end() && g_hunts.size() >= MAX_HUNTS) {
            uint64_t oldestK = 0; uint32_t oldestT = UINT32_MAX;
            for (const auto &kv : g_hunts) if (kv.second.lastKick < oldestT) { oldestT = kv.second.lastKick; oldestK = kv.first; }
            g_hunts.erase(oldestK);
        }
        AttackerHunt h{};
        memcpy(h.mac, mac, 6);
        strncpy(h.attackType, attackType ? attackType : "?", sizeof(h.attackType) - 1);
        h.startedAt = priorStartedAt;
        h.lastKick = now;
        g_hunts[k] = h;
        if (trilatOn && !::triangulationActive.load()) {
            startTrilat = true;
            macS = macStr(mac);
        }
    }
    if (startTrilat) ::startTriangulation(macS, g_arSecsTrilat.load());
    attack_responseArm(mac, attackType);
    ::detect_logIncident(String("ATTACKER_HUNT:") + macStr(mac) + ":" + String(attackType ? attackType : "?"), nullptr);
    if (sentinel_isRunning() && g_meshAttackerHunt.load() && meshRateGate("HUNT_" + macStr(mac), 60000)) {
        sendToSerial1(getNodeId() + ": ATTACKER_HUNT:" + macStr(mac) + ":" + String(attackType ? attackType : "?"), true);
    }
}
size_t attacker_huntCount() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g_hunts.size();
}

// =============================================================================
// Feature 5: Distributed 4-way handshake reconstruction
// =============================================================================
PsramMap<uint64_t, HandshakeReconstruction> g_hshk;
std::atomic<uint32_t> g_krackEvents{0};
static constexpr size_t MAX_HSHK = 48;
static constexpr size_t MAX_HSHK_FRAGS = 16;

static uint64_t hshkKey(const uint8_t *bssid, const uint8_t *sta) {
    uint64_t kb = 0, ks = 0;
    for (int i = 0; i < 6; ++i) kb = (kb << 8) | bssid[i];
    for (int i = 0; i < 6; ++i) ks = (ks << 8) | sta[i];
    return kb ^ (ks * 0x9E3779B97F4A7C15ULL);
}

uint8_t classifyEapolMsg(uint16_t keyInfo) {
    bool pairwise = (keyInfo >> 3) & 1;
    bool install  = (keyInfo >> 6) & 1;
    bool ack      = (keyInfo >> 7) & 1;
    bool mic      = (keyInfo >> 8) & 1;
    bool secure   = (keyInfo >> 9) & 1;
    if (!pairwise) return 0;
    if (!install && ack && !mic) return 1;
    if (!install && !ack && mic && !secure) return 2;
    if (install && ack && mic) return 3;
    if (!install && !ack && mic && secure) return 4;
    return 0;
}

void hshkRecord(const uint8_t *bssid, const uint8_t *sta, uint8_t msgNum,
                       uint64_t replayCtr, int8_t rssi, const char *nodeId, uint32_t now) {
    if (msgNum < 1 || msgNum > 4) return;
    if (bssid[0] & 0x02) return;
    uint64_t k = hshkKey(bssid, sta);
    auto it = g_hshk.find(k);
    if (it == g_hshk.end()) {
        if (g_hshk.size() >= MAX_HSHK) {
            uint64_t oldestK = 0; uint32_t oldestT = UINT32_MAX;
            for (const auto &kv : g_hshk) if (kv.second.lastSeen < oldestT) { oldestT = kv.second.lastSeen; oldestK = kv.first; }
            g_hshk.erase(oldestK);
        }
        HandshakeReconstruction r{};
        memcpy(r.bssid, bssid, 6);
        memcpy(r.sta, sta, 6);
        r.seenMask = 0;
        r.firstSeen = now;
        r.lastSeen = now;
        r.krackEvents = 0;
        g_hshk[k] = r;
        it = g_hshk.find(k);
    }
    HandshakeReconstruction &r = it->second;
    HandshakeFragment f{};
    memcpy(f.bssid, bssid, 6);
    memcpy(f.sta, sta, 6);
    f.msgNum = msgNum;
    f.replayCtr = replayCtr;
    f.rssi = rssi;
    f.ts = now;
    strncpy(f.nodeId, nodeId, sizeof(f.nodeId) - 1);
    r.fragments.push_back(f);
    if (r.fragments.size() > MAX_HSHK_FRAGS) r.fragments.erase(r.fragments.begin());
    r.seenMask |= (1 << (msgNum - 1));
    r.lastSeen = now;
}

size_t hshk_count() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g_hshk.size();
}

// =============================================================================
// Feature 2: Probe-graph identity correlator
// =============================================================================
CacheMap<uint32_t, ProbeGraphIdentity> g_pgGraph;

uint32_t pg_computeHashFromBytes(const uint8_t *ieFp12, const uint8_t *ieOrderBytes,
                                 uint8_t ieOrderLen, const uint8_t *chanSeq, uint8_t chanSeqLen) {
    uint32_t h = 0x811C9DC5;
    if (ieFp12) for (uint8_t i = 0; i < 12; ++i) { h ^= ieFp12[i]; h *= 16777619u; }
    if (ieOrderBytes && ieOrderLen) for (uint8_t i = 0; i < ieOrderLen; ++i) { h ^= ieOrderBytes[i]; h *= 16777619u; }
    if (chanSeq && chanSeqLen) for (uint8_t i = 0; i < chanSeqLen; ++i) { h ^= chanSeq[i]; h *= 16777619u; }
    return h;
}

void pg_announceLocalIdentity(uint32_t hash, const char *localTrackId, int8_t rssi) {
    if (!localTrackId) return;
    uint32_t now = millis();
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    cacheRoomCapped(g_pgGraph, hash, MAX_PG_GRAPH, [](const ProbeGraphIdentity &g) { return g.lastSeen; });
    auto &id = g_pgGraph[hash];
    if (id.hash == 0) {
        id.hash = hash;
        id.firstSeen = now;
        id.bestRssi = rssi;
        id.sightingCount = 1;
        strncpy(id.localTrackId, localTrackId, sizeof(id.localTrackId) - 1);
    } else {
        if (rssi > id.bestRssi) id.bestRssi = rssi;
        if (id.sightingCount < 255) id.sightingCount++;
    }
    id.lastSeen = now;
    String me = getNodeId();
    auto selfIt = std::find_if(id.nodes.begin(), id.nodes.end(),
        [&me](const ProbeGraphIdentity::NodeSeen &n) { return n.nodeId == me; });
    if (selfIt != id.nodes.end()) {
        selfIt->rssi = rssi; selfIt->ts = now;
    } else {
        ProbeGraphIdentity::NodeSeen ns;
        ns.nodeId = me; ns.rssi = rssi; ns.ts = now;
        id.nodes.push_back(ns);
    }
    if (meshEnabled) {
        meshEnqueuePrio(me + ": IDHASH:" + String(hash) + ":" +
                        String(localTrackId) + ":" + String(rssi), PRIO_IDLE);
    }
}

void pg_init() {}
size_t pg_size() {
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    return g_pgGraph.size();
}

// =============================================================================
// Persistence (SD snapshot of mid-term state across reboot)
// =============================================================================
static constexpr const char *SNAP_PATH = "/detect_state.bin";
static constexpr uint32_t SNAP_MAGIC = 0xA111EDD1;
static constexpr uint16_t SNAP_VER   = 4;

struct SnapHeader {
    uint32_t magic;
    uint16_t ver;
    uint16_t _pad;
    uint32_t chains;
    uint32_t airtag;
    uint32_t recon;
    uint32_t tsf;
    uint32_t pwna;
};

void persistSnapshot() {
    if (!SafeSD::isAvailable()) return;
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    const char *tmpPath = "/detect_state.tmp";
    File f = SafeSD::open(tmpPath, FILE_WRITE);
    SdWriter f_w(f);
    if (!f) return;
    SnapHeader h{};
    h.magic = SNAP_MAGIC;
    h.ver = SNAP_VER;
    h._pad = 0;
    h.chains = 0;
    h.airtag = 0;
    h.recon  = g_recon.size();
    h.tsf    = 0;
    h.pwna   = g_pwna.size();
    f_w.write(reinterpret_cast<const uint8_t*>(&h), sizeof(h));
    for (const auto &kv : g_recon) {
        char id[10] = {0};
        strncpy(id, kv.second.identityId, 9);
        f_w.write(reinterpret_cast<const uint8_t*>(id), 10);
        f_w.write(&kv.second.score, 1);
        f_w.write(reinterpret_cast<const uint8_t*>(kv.second.reasons), 96);
        f_w.write(reinterpret_cast<const uint8_t*>(&kv.second.ts), 4);
    }
    for (const auto &kv : g_pwna) {
        f_w.write(kv.second.bssid, 6);
        f_w.write(reinterpret_cast<const uint8_t*>(&kv.second.observations), 2);
        int8_t br = kv.second.bestRssi;
        f_w.write(reinterpret_cast<const uint8_t*>(&br), 1);
        int8_t lr = kv.second.lastRssi;
        f_w.write(reinterpret_cast<const uint8_t*>(&lr), 1);
        f_w.write(reinterpret_cast<const uint8_t*>(&kv.second.firstSeen), 4);
        f_w.write(reinterpret_cast<const uint8_t*>(&kv.second.lastSeen), 4);
        f_w.write(reinterpret_cast<const uint8_t*>(kv.second.snippet), sizeof(kv.second.snippet));
    }
    f.close();
    if (!f_w.ok()) {
        SafeSD::remove(tmpPath);
        return;
    }
    sdCommitStaged(tmpPath, SNAP_PATH, "/detect_state.bak", f_w.bytes());
}

void loadSnapshot() {
    if (!SafeSD::isAvailable()) return;
    const char *path = SafeSD::exists(SNAP_PATH) ? SNAP_PATH : "/detect_state.bak";
    if (!SafeSD::exists(path)) return;
    File f = SafeSD::open(path, FILE_READ);
    if (!f) return;
    SnapHeader h{};
    if (f.read(reinterpret_cast<uint8_t*>(&h), sizeof(h)) != sizeof(h)) { f.close(); return; }
    if (h.magic != SNAP_MAGIC || h.ver != SNAP_VER) { f.close(); return; }
    std::lock_guard<std::recursive_mutex> lk(g_mtx);
    for (uint32_t i = 0; i < h.recon; ++i) {
        char id[10] = {0};
        ReconAlert r{};
        if (f.read(reinterpret_cast<uint8_t*>(id), 10) != 10) break;
        if (f.read(&r.score, 1) != 1) break;
        if (f.read(reinterpret_cast<uint8_t*>(r.reasons), 96) != 96) break;
        if (f.read(reinterpret_cast<uint8_t*>(&r.ts), 4) != 4) break;
        id[sizeof(id) - 1] = '\0';
        r.reasons[sizeof(r.reasons) - 1] = '\0';
        strncpy(r.identityId, id, 9);
        cacheRoomCapped(g_recon, String(id), MAX_RECON, [](const ReconAlert &a) { return a.ts; });
        g_recon[String(id)] = r;
    }
    for (uint32_t i = 0; i < h.pwna; ++i) {
        PwnagotchiSighting p{};
        if (f.read(p.bssid, 6) != 6) break;
        if (f.read(reinterpret_cast<uint8_t*>(&p.observations), 2) != 2) break;
        int8_t br;
        if (f.read(reinterpret_cast<uint8_t*>(&br), 1) != 1) break;
        p.bestRssi = br;
        int8_t lr;
        if (f.read(reinterpret_cast<uint8_t*>(&lr), 1) != 1) break;
        p.lastRssi = lr;
        if (f.read(reinterpret_cast<uint8_t*>(&p.firstSeen), 4) != 4) break;
        if (f.read(reinterpret_cast<uint8_t*>(&p.lastSeen), 4) != 4) break;
        if (f.read(reinterpret_cast<uint8_t*>(p.snippet), sizeof(p.snippet)) != sizeof(p.snippet)) break;
        p.snippet[sizeof(p.snippet) - 1] = '\0';
        if (g_pwna.size() >= MAX_PWNA) break;
        g_pwna[packMac(p.bssid)] = p;
    }
    f.close();
}

// =============================================================================
// Unified incidents log — captures every detector mesh line (local TX + peer RX)
// to /incidents.jsonl on SD + small in-RAM ring for fast UI render.
// =============================================================================
static PsramDeque<String> g_incidentRing;
static std::recursive_mutex g_incidentMtx;
static constexpr size_t MAX_INCIDENT_RING = 200;

static bool isDetectorPrefix(const String &type) {
    static const char *kPrefixes[] = {
        "DEAUTH_FORGE","DEAUTH_FLOOD","EVILTWIN","KARMA_CAND","KARMA_CONFIRMED",
        "BEACON_FORGE","PMKID_HARVEST","PMKID_FORGE","EAPOL_BAIT","PROBE_FLOOD",
        "CSA_SPOOF","QUIET_ABUSE",
        "PROBE_FLOOD_BEHAVE","ASSOC_SLEEP","SAE_DOS",
        "OWE_ABUSE","SSID_CONFUSION","FRAG","KRACK","PWNAGOTCHI",
        "ATTACKER_HUNT","RECON","HSHK","DEAUTH_AP_TARGETED",
        "PROBE_FLOOD_AP","BEACON_FLOOD","AUTH_FLOOD",
        "JAMMING","JAMMING_BASELINE","MESH_FLOOD","MESH_SPOOF_SELF","RADIO_DETECTED",
        nullptr
    };
    for (const char **p = kPrefixes; *p; ++p) {
        if (type == *p) return true;
    }
    return false;
}

void detect_logIncident(const String &raw, const char *src, const String &ev) {
    if (raw.length() == 0) return;
    const char *rc = raw.c_str();
    const char *colon = strchr(rc, ':');
    if (!colon || colon == rc) return;
    size_t typeLen = (size_t)(colon - rc);
    static const char *kPrefixesFast[] = {
        "DEAUTH_FORGE","DEAUTH_FLOOD","EVILTWIN","KARMA_CAND","KARMA_CONFIRMED",
        "BEACON_FORGE","PMKID_HARVEST","PMKID_FORGE","EAPOL_BAIT","PROBE_FLOOD",
        "CSA_SPOOF","QUIET_ABUSE",
        "PROBE_FLOOD_BEHAVE","ASSOC_SLEEP","SAE_DOS",
        "OWE_ABUSE","SSID_CONFUSION","FRAG","KRACK","PWNAGOTCHI",
        "ATTACKER_HUNT","RECON","HSHK","DEAUTH_AP_TARGETED",
        "PROBE_FLOOD_AP","BEACON_FLOOD","AUTH_FLOOD",
        "JAMMING","JAMMING_BASELINE","MESH_FLOOD","MESH_SPOOF_SELF","RADIO_DETECTED", nullptr
    };
    bool matched = false;
    for (const char **p = kPrefixesFast; *p; ++p) {
        if (strlen(*p) == typeLen && memcmp(rc, *p, typeLen) == 0) {
            matched = true;
            break;
        }
    }
    if (!matched) return;
    String type = raw.substring(0, (int)typeLen);
    if (!isDetectorPrefix(type)) return;

    uint32_t now = millis();
    time_t ep = getRTCEpoch();
    String node = getNodeId();
    String escRaw = jsonEscape(raw);
    String line = String("{\"ts\":") + String(now) +
                  ",\"epoch\":" + String((uint32_t)ep) +
                  ",\"node\":\"" + node +
                  "\",\"src\":\"" + (src ? src : "local") +
                  "\",\"type\":\"" + type +
                  "\",\"raw\":\"" + escRaw + "\"" +
                  (ev.length() ? String(",\"ev\":") + ev : String()) + "}";

    {
        std::lock_guard<std::recursive_mutex> lk(g_incidentMtx);
        g_incidentRing.push_back(line);
        while (g_incidentRing.size() > MAX_INCIDENT_RING) g_incidentRing.pop_front();
    }
    logEventToSD("/incidents.jsonl", line);
}

String detect_getIncidentsJson(size_t maxEntries) {
    std::lock_guard<std::recursive_mutex> lk(g_incidentMtx);
    String out = "[";
    size_t total = g_incidentRing.size();
    size_t start = (maxEntries > 0 && maxEntries < total) ? (total - maxEntries) : 0;
    bool first = true;
    for (size_t i = start; i < total; ++i) {
        if (!first) out += ",";
        first = false;
        out += g_incidentRing[i];
    }
    out += "]";
    return out;
}

size_t detect_incidentCount() {
    std::lock_guard<std::recursive_mutex> lk(g_incidentMtx);
    return g_incidentRing.size();
}

void detect_clearIncidents() {
    {
        std::lock_guard<std::recursive_mutex> lk(g_incidentMtx);
        g_incidentRing.clear();
    }
    if (SafeSD::exists("/incidents.jsonl")) {
        SafeSD::remove("/incidents.jsonl");
    }
    if (SafeSD::exists("/incidents_old.jsonl")) {
        SafeSD::remove("/incidents_old.jsonl");
    }
}

} // namespace ah_detect
