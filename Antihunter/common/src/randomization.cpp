// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "randomization.h"
#include "scanner.h"
#include "hardware.h"
#include "ah_network.h"
#include "main.h"
#include "detect.h"
#include "cache_heap.h"
#include "cache_shed.h"
#include "mac_linker.h"
#if AH_WEB_UI
#include "web_api.h"
#endif
#include <algorithm>
#include <iterator>
#include <cmath>
#include <mutex>
#include <numeric>

#include <SD.h>
#include "ah_json.h"
#include <NimBLEAddress.h>
#include <NimBLEDevice.h>
#include <NimBLEAdvertisedDevice.h>
#include <NimBLEScan.h>

extern "C" {
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "esp_heap_caps.h"
}

extern NimBLEScan *pBLEScan;

// Bluetooth SIG assigned company identifiers (subset)
struct BleCompanyEntry { uint16_t cid; const char *name; };
static const BleCompanyEntry kBleCompanies[] = {
    {0x0002, "Intel"}, {0x0006, "Microsoft"}, {0x0008, "Motorola"}, {0x000A, "Qualcomm"},
    {0x000D, "Texas Instruments"}, {0x000F, "Broadcom"}, {0x001D, "Qualcomm"}, {0x0043, "Parrot"},
    {0x0046, "MediaTek"}, {0x004C, "Apple"}, {0x0055, "Plantronics"}, {0x0057, "Harman"},
    {0x0059, "Nordic Semi"}, {0x005C, "Belkin"}, {0x005D, "Realtek"}, {0x006B, "Polar Electro"},
    {0x0075, "Samsung"}, {0x0087, "Garmin"}, {0x009E, "Bose"}, {0x009F, "Suunto"},
    {0x00C4, "LG Electronics"}, {0x00CC, "Beats"}, {0x00E0, "Google"}, {0x0103, "Bang & Olufsen"},
    {0x012D, "Sony"}, {0x0171, "Amazon"}, {0x018E, "Google"}, {0x01AB, "Meta"},
    {0x01DA, "Logitech"}, {0x0211, "Telink"}, {0x022B, "Tesla"}, {0x027D, "Huawei"},
    {0x02A6, "Bosch"}, {0x02B2, "Oura"}, {0x02C5, "Lenovo"}, {0x02E5, "Espressif"},
    {0x02F2, "GoPro"}, {0x02FF, "Silicon Labs"}, {0x0304, "Oura"}, {0x038F, "Xiaomi"},
    {0x03FF, "Withings"}, {0x041E, "Dell"}, {0x0446, "NETGEAR"}, {0x0494, "Sennheiser"},
    {0x04AD, "Shure"}, {0x0553, "Nintendo"}, {0x058E, "Meta"}, {0x05A7, "Sonos"},
    {0x067C, "Tile"}, {0x072F, "OnePlus"}, {0x079A, "OPPO"}, {0x07A2, "Roku"},
    {0x07C9, "Skullcandy"}, {0x0837, "vivo"}, {0x0870, "Wyze"}, {0x08AA, "DJI"},
    {0x08C3, "Chipolo"}, {0x0CC2, "Anker"}, {0x0E41, "ASUS"},
};

static const char *lookupBleCompany(uint16_t cid) {
    for (const auto &e : kBleCompanies) {
        if (e.cid == cid) return e.name;
    }
    return nullptr;
}

std::atomic<bool> randomizationDetectionEnabled{false};
ActiveSessionsMap activeSessions;
DeviceIdentitiesMap deviceIdentities;
uint32_t identityIdCounter = 0;
QueueHandle_t probeRequestQueue = nullptr;
QueueHandle_t authFrameQueue = nullptr;
QueueHandle_t bleAdvQueue = nullptr;

extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern TaskHandle_t workerTaskHandle;
extern String macFmt6(const uint8_t *m);
extern bool parseMac6(const String &in, uint8_t out[6]);
extern bool radioStartSTA();
extern bool radioStopSTA();
extern std::atomic<bool> scanning;
extern void radioStartBLE();
extern bool radioStartBLEChecked();
extern std::atomic<bool> meshTxDraining;

std::mutex randMutex;
static maclink::Linker *s_linker = nullptr;
// Each way of linking was right at least this often on labelled recordings of real devices.
static constexpr float kLinkConfidence[maclink::HOWS] = {1.0f, 1.0f, 0.95f, 0.90f, 0.90f};
// The linker decides 11 s after a new address starts, looked at every 5 s. This is for addresses heard too rarely.
constexpr uint32_t UNDECIDED_MS = 17000;
constexpr uint32_t LINK_STEP_MS = 250;
constexpr uint32_t LAST_REPORT_WAIT_MS = 30000;
constexpr uint32_t BLE_SLOT_MS = 140;
constexpr uint32_t BLE_SLOT_EVERY_MS = 430;
constexpr uint32_t BLE_SLOT_JITTER_MS = 60;
constexpr uint16_t BLE_SLOT_WINDOW_MS = 35;
constexpr uint32_t BLE_SLOTS_PER_LONG_RANGE = 8;
static uint32_t randMovedToSd = 0;
static IdentityMerges s_merges;

bool isRandomizedMAC(const uint8_t *mac) {
    return (mac[0] & 0x02) && !(mac[0] & 0x01);
}

static bool sessionRotates(const ProbeSession &s) {
    return s.primaryChannel == 0 || isRandomizedMAC(s.mac);
}

static const char kRandArchivePath[] = "/rand_identities_archive.jsonl";
static SdLineBatch s_randArchive(kRandArchivePath);

// Caller holds randMutex.
static void archiveIdentity(const DeviceIdentity &id) {
    JsonDocument doc(AhJsonAllocator::get());
    doc["identityId"] = id.identityId;
    JsonArray macs = doc["macs"].to<JsonArray>();
    for (const auto &m : id.macs) macs.add(macFmt6(m.bytes.data()));
    doc["firstSeen"] = id.firstSeen;
    doc["lastSeen"] = id.lastSeen;
    doc["confidence"] = id.confidence;
    doc["sessionCount"] = id.sessionCount;
    doc["isBLE"] = id.isBLE;
    doc["deviceName"] = id.deviceName;
    doc["probedSSID"] = id.probedSSID;
    doc["rssiAvg"] = id.rssiAvg;
    doc["rssiMin"] = id.rssiMin;
    doc["rssiMax"] = id.rssiMax;
    doc["primaryChannel"] = id.primaryChannel;
    doc["probeCount"] = id.probeCount;
    if (doc.overflowed()) Serial.printf("[RAND] Archive line for %s truncated (macs:%u)\n", id.identityId, (unsigned)id.macs.size());
    String line;
    serializeJson(doc, line);
    s_randArchive.add(line.c_str(), line.length());
}

// Caller holds randMutex.
static void archiveSession(const ProbeSession &s) {
    JsonDocument doc(AhJsonAllocator::get());
    doc["session"] = macFmt6(s.mac);
    doc["start"] = s.startTime;
    doc["last"] = s.lastSeen;
    doc["probes"] = s.probeCount;
    doc["ssid"] = s.probedSSID;
    if (s.linkedToIdentity) doc["identity"] = s.linkedIdentityId;
    char line[320];
    const size_t n = serializeJson(doc, line, sizeof(line));
    s_randArchive.add(line, n);
}

static constexpr size_t kRandNodeBytes = 4 * sizeof(void *);
static constexpr size_t kSessionBytes = sizeof(ActiveSessionsMap::value_type) + kRandNodeBytes;
static constexpr size_t kIdentityBytes = sizeof(DeviceIdentitiesMap::value_type) + kRandNodeBytes;

static void randNoteMoved(size_t n) {
    if (!n) return;
    randMovedToSd += (uint32_t)n;
    if (s_randArchive.flush()) g_sdRecordsMoved += (uint32_t)n;
}

// Caller holds randMutex; moves the oldest eighth to the SD archive.
static size_t randShedSessions(void *) {
    const size_t n = shedOldestEighth(activeSessions, millis(), [](const ProbeSession &s) { return s.lastSeen; },
                                      [](const ActiveSessionsMap::value_type &kv) { archiveSession(kv.second); });
    randNoteMoved(n);
    return n;
}

static size_t randShedIdentities(void *) {
    const size_t n = shedOldestEighth(deviceIdentities, millis(), [](const DeviceIdentity &d) { return d.lastSeen; },
                                      [](const DeviceIdentitiesMap::value_type &kv) { archiveIdentity(kv.second); });
    randNoteMoved(n);
    return n;
}

static size_t randShedAll(void *) {
    return randShedSessions(nullptr) + randShedIdentities(nullptr);
}

static size_t randShedFromOtherCache(void *) {
    if (!randMutex.try_lock()) return 0;
    const size_t n = randShedAll(nullptr);
    randMutex.unlock();
    return n;
}

// Caller holds randMutex. A session the cache region cannot hold goes to the SD archive instead.
static void admitSession(const String &key, const ProbeSession &session) {
    if (cacheHeapMakeRoom(kSessionBytes, &randMutex, randShedAll, nullptr)) {
        activeSessions[key] = session;
        return;
    }
    archiveSession(session);
    randNoteMoved(1);
}

bool isGlobalMAC(const uint8_t *mac) {
    return !(mac[0] & 0x02) && !(mac[0] & 0x01);
}

uint16_t computeCRC16(const uint8_t *data, uint16_t length) {
    uint16_t crc = 0xFFFF;
    for (uint16_t i = 0; i < length; i++) {
        crc ^= static_cast<uint16_t>(data[i]) << 8;
        for (uint8_t j = 0; j < 8; j++) {
            if (crc & 0x8000) {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    return crc;
}

String generateTrackId() {
    identityIdCounter++;
    char id[10];
    snprintf(id, sizeof(id), "T-%04X", (identityIdCounter & 0xFFFF));
    return String(id);
}

bool detectGlobalMACLeak(const ProbeSession& session, uint8_t* globalMac) {
    if (!isRandomizedMAC(session.mac)) {
        return false;
    }
    
    for (const auto& entry : activeSessions) {
        const ProbeSession& candidate = entry.second;
        if (isRandomizedMAC(candidate.mac)) continue;
        if (!isGlobalMAC(candidate.mac)) continue;
        
        uint32_t timeDelta = (session.lastSeen > candidate.lastSeen) ?
                            (session.lastSeen - candidate.lastSeen) :
                            (candidate.lastSeen - session.lastSeen);
        if (timeDelta > 30000) continue;
        
        bool seqMatch = false;
        if (session.seqNumValid && candidate.seqNumValid) {
            uint16_t seqDelta = (session.lastSeqNum >= candidate.lastSeqNum) ?
                               (session.lastSeqNum - candidate.lastSeqNum) :
                               ((4096 + session.lastSeqNum - candidate.lastSeqNum) & 0x0FFF);
            seqMatch = (seqDelta > 0 && seqDelta < 200);
        }
        
        uint8_t fpMatches = 0;
        bool fpMatch = matchFingerprints(session.fingerprint, candidate.fingerprint, fpMatches);
        
        if (seqMatch || (fpMatch && fpMatches >= 2)) {
            memcpy(globalMac, candidate.mac, 6);
            return true;
        }
    }
    
    return false;
}

void extractIEOrderSignature(const uint8_t *ieData, uint16_t ieLength, IEOrderSignature& sig) {
    memset(&sig, 0, sizeof(sig));
    
    uint16_t pos = 0;
    uint8_t idx = 0;
    
    while (pos + 2 <= ieLength && idx < 16) {
        uint8_t id = ieData[pos];
        uint8_t len = ieData[pos + 1];
        
        if (pos + 2 + len > ieLength) break;
        
        sig.ieTypes[idx++] = id;
        pos += 2 + len;
    }
    
    sig.ieCount = idx;
    sig.orderHash = computeCRC16(sig.ieTypes, sig.ieCount);
}

void extractIEFingerprint(const uint8_t *ieData, uint16_t ieLength, uint16_t fingerprint[6]) {
    memset(fingerprint, 0, 6 * sizeof(uint16_t));
    
    uint16_t pos = 0;
    uint8_t htCapBuf[32] = {0};
    uint8_t vhtCapBuf[16] = {0};
    uint8_t ratesBuf[16] = {0};
    uint8_t extCapBuf[16] = {0};
    uint8_t vendorBuf[64] = {0};
    uint16_t htLen = 0, vhtLen = 0, ratesLen = 0, extCapLen = 0, vendorLen = 0;
    
    while (pos + 2 <= ieLength) {
        uint8_t id = ieData[pos];
        uint8_t len = ieData[pos + 1];
        
        if (pos + 2 + len > ieLength) break;
        
        const uint8_t *ieBody = &ieData[pos + 2];
        
        switch (id) {
            case 1:   // Supported Rates
            case 50:  // Extended Supported Rates - merge em
                if (ratesLen + len <= 16) {
                    memcpy(ratesBuf + ratesLen, ieBody, len);
                    ratesLen += len;
                }
                break;
            case 45:
                if (len <= 32) {
                    memcpy(htCapBuf, ieBody, len);
                    htLen = len;
                }
                break;
            case 127:
                if (len <= 16) {
                    memcpy(extCapBuf, ieBody, len);
                    extCapLen = len;
                }
                break;
            case 191:
                if (len <= 16) {
                    memcpy(vhtCapBuf, ieBody, len);
                    vhtLen = len;
                }
                break;
            case 221:
                if (vendorLen + len < 64) {
                    size_t copyLen = min(static_cast<int>(len), 8);
                    memcpy(vendorBuf + vendorLen, ieBody, copyLen);
                    vendorLen += copyLen;
                }
                break;
        }
        
        pos += 2 + len;
    }
    
    fingerprint[0] = htLen > 0 ? computeCRC16(htCapBuf, htLen) : 0;
    fingerprint[1] = vhtLen > 0 ? computeCRC16(vhtCapBuf, vhtLen) : 0;
    fingerprint[2] = ratesLen > 0 ? computeCRC16(ratesBuf, ratesLen) : 0;
    fingerprint[3] = extCapLen > 0 ? computeCRC16(extCapBuf, extCapLen) : 0;
    fingerprint[4] = vendorLen > 0 ? computeCRC16(vendorBuf, vendorLen) : 0;
    fingerprint[5] = (fingerprint[0] ^ fingerprint[1]) + (fingerprint[2] ^ fingerprint[3]);
}


void extractBLEFingerprintFromPayload(const uint8_t* payload, uint8_t payloadLen, uint16_t fingerprint[6]) {
    memset(fingerprint, 0, 6 * sizeof(uint16_t));
    if (!payload || payloadLen == 0) return;

    uint8_t tempBuf[64] = {0};
    uint16_t bufPos = 0;

    uint16_t i = 0;
    while (i < payloadLen && bufPos < 48) {
        uint8_t adLen = payload[i];
        if (adLen == 0 || i + adLen >= payloadLen) break;
        uint8_t adType = payload[i + 1];
        const uint8_t* adData = payload + i + 2;
        uint8_t adDataLen = adLen - 1;

        if (adType == 0xFF) {
            uint16_t copyLen = min(static_cast<uint8_t>(16), adDataLen);
            if (bufPos + copyLen > 48) copyLen = 48 - bufPos;
            memcpy(tempBuf + bufPos, adData, copyLen);
            bufPos += copyLen;
        } else if (adType == 0x02 || adType == 0x03 || adType == 0x06 || adType == 0x07 ||
                   adType == 0x14 || adType == 0x15) {
            uint16_t copyLen = min(static_cast<uint8_t>(16), adDataLen);
            if (bufPos + copyLen > 48) copyLen = 48 - bufPos;
            memcpy(tempBuf + bufPos, adData, copyLen);
            bufPos += copyLen;
        } else if (adType == 0x16 || adType == 0x20 || adType == 0x21) {
            uint16_t copyLen = min(static_cast<uint8_t>(8), adDataLen);
            if (bufPos + copyLen > 48) copyLen = 48 - bufPos;
            memcpy(tempBuf + bufPos, adData, copyLen);
            bufPos += copyLen;
        }

        i += adLen + 1;
    }

    if (bufPos > 0) {
        uint16_t seg1Len = min(static_cast<uint16_t>(16), bufPos);
        uint16_t seg2Len = bufPos > 16 ? min(static_cast<uint16_t>(16), static_cast<uint16_t>(bufPos - 16)) : 0;
        uint16_t seg3Len = bufPos > 32 ? min(static_cast<uint16_t>(16), static_cast<uint16_t>(bufPos - 32)) : 0;

        fingerprint[0] = seg1Len > 0 ? computeCRC16(tempBuf, seg1Len) : 0;
        fingerprint[1] = seg2Len > 0 ? computeCRC16(tempBuf + 16, seg2Len) : 0;
        fingerprint[2] = seg3Len > 0 ? computeCRC16(tempBuf + 32, seg3Len) : 0;
        fingerprint[3] = bufPos;
        fingerprint[4] = (fingerprint[0] ^ fingerprint[1]);
        fingerprint[5] = (fingerprint[0] + fingerprint[1] + fingerprint[2]) & 0xFFFF;
    }
}

float calculateIntervalConsistency(const uint32_t intervals[], uint8_t count) {
    if (count < 3) return 0.0f;
    
    uint32_t sum = 0;
    for (uint8_t i = 0; i < count; i++) sum += intervals[i];
    uint32_t mean = sum / count;
    
    if (mean == 0) return 0.0f;
    
    uint32_t variance = 0;
    for (uint8_t i = 0; i < count; i++) {
        int32_t diff = static_cast<int32_t>(intervals[i]) - static_cast<int32_t>(mean);
        variance += static_cast<uint32_t>(diff * diff);
    }
    variance /= count;

    float stdDev = sqrtf(static_cast<float>(variance));
    float cv = stdDev / static_cast<float>(mean);
    
    return max(0.0f, 1.0f - (cv / 0.5f));
}

float calculateRssiConsistency(const int8_t readings[], uint8_t count) {
    if (count < 2) return 0.0f;
    
    int16_t sum = 0;
    for (uint8_t i = 0; i < count; i++) sum += readings[i];
    int8_t mean = sum / count;
    
    uint32_t variance = 0;
    for (uint8_t i = 0; i < count; i++) {
        int16_t diff = readings[i] - mean;
        variance += static_cast<uint32_t>(diff * diff);
    }
    variance /= count;

    float stdDev = sqrtf(static_cast<float>(variance));

    if (stdDev > 15.0f) return 0.1f;
    if (stdDev > 10.0f) return 0.5f;
    return 0.9f;
}

uint32_t countChannels(uint32_t bitmap) {
    uint32_t count = 0;
    while (bitmap) {
        count += bitmap & 1;
        bitmap >>= 1;
    }
    return count;
}

bool isMinimalSignature(const uint16_t fingerprint[6]) {
    auto nonZero = std::count_if(fingerprint, fingerprint + 4,
                                 [](uint16_t v) { return v != 0; });
    return nonZero <= 1;
}

bool matchFingerprints(const uint16_t fp1[6], const uint16_t fp2[6], uint8_t& matches) {
    matches = 0;
    
    bool fp1Minimal = isMinimalSignature(fp1);
    bool fp2Minimal = isMinimalSignature(fp2);
    
    for (int i = 0; i < 5; i++) {
        if (fp1[i] != 0 && fp2[i] != 0 && fp1[i] == fp2[i]) {
            matches++;
        }
    }
    
    if(fp1Minimal || fp2Minimal) {
        return matches >= 1;
    }
    
    return matches >= FINGERPRINT_MATCH_THRESHOLD;
}

void processProbeRequest(const uint8_t *mac, int8_t rssi, uint8_t channel, uint8_t heardOn,
                        const uint8_t *payload, uint16_t length) {
    if (!randomizationDetectionEnabled || !probeRequestQueue) return;
    
    bool isRand = isRandomizedMAC(mac);
    bool isGlobal = isGlobalMAC(mac);
    
    if (!isRand && !isGlobal) {
        return;
    }
    
    ProbeRequestEvent event{};
    event.ms = millis();
    memcpy(event.mac, mac, 6);
    event.rssi = rssi;
    event.channel = channel;
    event.heardOn = heardOn;
    event.payloadLen = min(static_cast<uint16_t>(128), length);
    if (length > 0 && payload) {
        memcpy(event.payload, payload, event.payloadLen);
    }
    
    BaseType_t higher_prio_woken = pdFALSE;
    if (xQueueSendFromISR(probeRequestQueue, &event, &higher_prio_woken) != pdTRUE)
        g_probeQueueDrops.fetch_add(1, std::memory_order_relaxed);
    if (higher_prio_woken) portYIELD_FROM_ISR();
}

uint16_t extractSequenceNumber(const uint8_t *payload, uint16_t length) {
    if (length < 24) return 0;
    uint16_t seqCtrl = (payload[23] << 8) | payload[22];
    return (seqCtrl >> 4) & 0x0FFF;
}

void correlateAuthFrameToRandomizedSession(const uint8_t* globalMac, int8_t rssi, 
                                           uint8_t channel, const uint8_t* frame, uint16_t frameLen) {
    std::lock_guard<std::mutex> lock(randMutex);
    
    uint32_t now = millis();
    uint16_t seqNum = extractSequenceNumber(frame, frameLen);
    
    String bestSessionKey;
    float bestScore = 0.0f;
    
    for (auto& sessionEntry : activeSessions) {
        ProbeSession& session = sessionEntry.second;
        
        if (!sessionRotates(session)) continue;
        if (session.linkedToIdentity) continue;
        if ((now - session.lastSeen) > 30000) continue;
        if (session.probeCount < 1) continue; // TODO fix this, right now all shall pass
        
        float score = 0.0f;
        
        if (session.seqNumValid && seqNum > 0) {
            uint16_t seqDelta = (seqNum >= session.lastSeqNum) ?
                               (seqNum - session.lastSeqNum) :
                               ((4096 + seqNum - session.lastSeqNum) & 0x0FFF);
            
            if (seqDelta < 100) {
                score += 0.60f * (1.0f - (seqDelta / 100.0f));
            }
        }
        
        int8_t sessionAvgRssi = session.rssiSum / max(1, static_cast<int>(session.probeCount));
        int8_t rssiDelta = abs(rssi - sessionAvgRssi);
        if (rssiDelta < 20) {
            score += 0.25f * (1.0f - (rssiDelta / 40.0f));
        }
        
        uint32_t timeDelta = now - session.lastSeen;
        if (timeDelta < 15000) {
            score += 0.15f * (1.0f - (timeDelta / 15000.0f));
        }
        
        if (score > bestScore) {
            bestScore = score;
            bestSessionKey = sessionEntry.first;
        }
    }
    
    if (bestScore > 0.40f && !bestSessionKey.isEmpty()) {
        ProbeSession& bestSession = activeSessions[bestSessionKey];

        bestSession.hasGlobalMacLeak = true;
        memcpy(bestSession.globalMacLeaked, globalMac, 6);

        Serial.printf("[RAND] AUTH LEAK: %s->%s sc:%.2f sq:%d->%d\n",
                     macFmt6(bestSession.mac).c_str(), macFmt6(globalMac).c_str(),
                     bestScore, bestSession.lastSeqNum, seqNum);

        if (bestSession.probeCount < 8) bestSession.probeCount = 8;
        linkSessionToTrackBehavioral(bestSession);
    }
}

// Everything from here to linkPending: caller holds randMutex.
static uint32_t linkId(const uint8_t *mac) { return maclink::fnv(mac, 6); }

static uint32_t deviceOf(const uint8_t *mac) { return s_linker ? s_linker->rootOf(linkId(mac)) : 0; }

static void hearFrame(const uint8_t *mac, bool ble, bool keeps, const uint8_t *data, size_t len, int8_t rssi, uint8_t channel, uint32_t ms) {
    if (!s_linker) return;
    maclink::Obs o;
    o.id = linkId(mac);
    o.ms = ms;
    o.ble = ble;
    o.data = data;
    o.len = len;
    o.rssi = rssi;
    o.keeps = keeps;
    o.ch = channel;
    s_linker->observe(o);
}

static bool hasMac(const DeviceIdentity &identity, const uint8_t *mac) {
    return std::any_of(identity.macs.begin(), identity.macs.end(),
        [mac](const MacAddress &m) { return memcmp(m.bytes.data(), mac, 6) == 0; });
}

// A full identity forgets its oldest address after the anchor.
static void addMac(DeviceIdentity &identity, const MacAddress &mac) {
    if (hasMac(identity, mac.bytes.data())) return;
    if (identity.macs.size() >= MAX_LINKED_MACS_PER_IDENTITY) identity.macs.erase(identity.macs.begin() + 1);
    identity.macs.push_back(mac);
}

// A device is named after one of its addresses, so an identity that holds that address stands for it too.
static DeviceIdentitiesMap::iterator findDevice(uint32_t device) {
    if (!device) return deviceIdentities.end();
    auto it = std::find_if(deviceIdentities.begin(), deviceIdentities.end(),
        [device](const DeviceIdentitiesMap::value_type &e) { return e.second.device == device; });
    if (it != deviceIdentities.end()) return it;
    return std::find_if(deviceIdentities.begin(), deviceIdentities.end(), [device](const DeviceIdentitiesMap::value_type &e) {
        return std::any_of(e.second.macs.begin(), e.second.macs.end(),
            [device](const MacAddress &m) { return linkId(m.bytes.data()) == device; });
    });
}

static void renameSessions(const char *from, const char *to) {
    for (auto &entry : activeSessions) {
        ProbeSession &s = entry.second;
        if (s.linkedToIdentity && strcmp(s.linkedIdentityId, from) == 0)
            strlcpy(s.linkedIdentityId, to, sizeof(s.linkedIdentityId));
    }
}

static void mergeIdentity(DeviceIdentity &into, const DeviceIdentity &from) {
    for (const auto &m : from.macs) addMac(into, m);
    if (!into.signature.hasFullSignature && from.signature.hasFullSignature) {
        memcpy(into.signature.ieFingerprint, from.signature.ieFingerprint, sizeof(into.signature.ieFingerprint));
        into.signature.ieOrder = from.signature.ieOrder;
        into.signature.hasFullSignature = true;
    }
    if (!into.signature.hasMinimalSignature && from.signature.hasMinimalSignature) {
        memcpy(into.signature.ieFingerprintMinimal, from.signature.ieFingerprintMinimal, sizeof(into.signature.ieFingerprintMinimal));
        into.signature.ieOrderMinimal = from.signature.ieOrderMinimal;
        into.signature.hasMinimalSignature = true;
    }
    into.signature.channelBitmap |= from.signature.channelBitmap;
    if (from.lastSeen > into.lastSeen) {
        into.lastSeen = from.lastSeen;
        into.rssiAvg = from.rssiAvg;
        if (from.sequenceValid) {
            into.lastSequenceNum = from.lastSequenceNum;
            into.sequenceValid = true;
        }
    }
    into.rssiMin = min(into.rssiMin, from.rssiMin);
    into.rssiMax = max(into.rssiMax, from.rssiMax);
    into.confidence = min(into.confidence, from.confidence);
    into.probeCount += from.probeCount;
    into.observedSessions = (uint8_t)min(255, into.observedSessions + from.observedSessions);
    if (!into.hasKnownGlobalMac && from.hasKnownGlobalMac) {
        memcpy(into.knownGlobalMac, from.knownGlobalMac, sizeof(into.knownGlobalMac));
        into.hasKnownGlobalMac = true;
    }
    if (into.primaryChannel == 0) into.primaryChannel = from.primaryChannel;
    if (into.probedSSID[0] == '\0') strlcpy(into.probedSSID, from.probedSSID, sizeof(into.probedSSID));
    if (into.deviceName[0] == '\0') strlcpy(into.deviceName, from.deviceName, sizeof(into.deviceName));
    if (into.mfrDataLen == 0) {
        into.mfrDataLen = from.mfrDataLen;
        memcpy(into.mfrData, from.mfrData, sizeof(into.mfrData));
    }
}

// How sure the links between the addresses are. One that the linker no longer knows leaves it as it was.
static float sureOf(const DeviceIdentity &identity) {
    float sure = 1.0f;
    for (const auto &m : identity.macs) {
        if (!deviceOf(m.bytes.data())) return identity.confidence;
        sure = min(sure, kLinkConfidence[s_linker->howOf(linkId(m.bytes.data()))]);
    }
    return sure;
}

static void splitIdentity(uint32_t device, uint32_t was) {
    auto it = findDevice(was);
    if (it == deviceIdentities.end()) return;
    DeviceIdentity &old = it->second;
    auto stay = std::stable_partition(old.macs.begin(), old.macs.end(),
        [device](const MacAddress &m) { return deviceOf(m.bytes.data()) != device; });
    if (stay == old.macs.end()) return;
    if (stay == old.macs.begin()) {
        old.device = device;
        return;
    }
    DeviceIdentity gone = old;
    gone.report = {};
    gone.macs.assign(stay, old.macs.end());
    old.macs.erase(stay, old.macs.end());
    old.device = was;
    gone.device = device;
    old.confidence = sureOf(old);
    gone.confidence = sureOf(gone);
    gone.observedSessions = (uint8_t)min<size_t>(255, gone.macs.size());
    old.observedSessions = (uint8_t)max(1, old.observedSessions - gone.observedSessions);
    gone.probeCount = 0;
    gone.hasKnownGlobalMac = false;
    gone.deviceName[0] = gone.probedSSID[0] = '\0';
    gone.mfrDataLen = 0;
    strlcpy(gone.identityId, generateTrackId().c_str(), sizeof(gone.identityId));
    for (const auto &m : gone.macs) {
        auto s = activeSessions.find(macFmt6(m.bytes.data()));
        if (s == activeSessions.end()) continue;
        ProbeSession &session = s->second;
        gone.probeCount += session.probeCount;
        if (session.deviceName[0]) strlcpy(gone.deviceName, session.deviceName, sizeof(gone.deviceName));
        if (session.probedSSID[0]) strlcpy(gone.probedSSID, session.probedSSID, sizeof(gone.probedSSID));
        if (session.mfrDataLen) {
            gone.mfrDataLen = session.mfrDataLen;
            memcpy(gone.mfrData, session.mfrData, sizeof(gone.mfrData));
        }
        if (session.linkedToIdentity) strlcpy(session.linkedIdentityId, gone.identityId, sizeof(session.linkedIdentityId));
    }
    old.probeCount -= min(old.probeCount, gone.probeCount);
    Serial.printf("[RAND] %s left %s as %s (macs:%u)\n", macFmt6(gone.macs[0].bytes.data()).c_str(), old.identityId,
                  gone.identityId, (unsigned)gone.macs.size());
    // Identities are kept by their first address, and the split may have changed which one that is.
    const String key = macFmt6(old.macs[0].bytes.data());
    if (it->first != key) {
        auto node = deviceIdentities.extract(it);
        node.key() = key;
        deviceIdentities.insert(std::move(node));
    }
    const String goneKey = macFmt6(gone.macs[0].bytes.data());
    if (cacheHeapMakeRoom(kIdentityBytes, &randMutex, randShedIdentities, nullptr)) {
        deviceIdentities[goneKey] = gone;
    } else {
        archiveIdentity(gone);
        randNoteMoved(1);
    }
}

static void applyLink(const maclink::Result &link) {
    if (!link.changed) return;
    if (link.how == maclink::NONE) {
        splitIdentity(link.root, link.was);
        return;
    }
    auto kept = findDevice(link.root), other = findDevice(link.was);
    if (kept == deviceIdentities.end()) std::swap(kept, other);
    if (kept == deviceIdentities.end()) return;
    if (other != deviceIdentities.end() && other != kept) {
        const DeviceIdentity &a = kept->second, &b = other->second;
        if (b.firstSeen < a.firstSeen || (b.firstSeen == a.firstSeen && strcmp(b.identityId, a.identityId) < 0)) std::swap(kept, other);
        mergeIdentity(kept->second, other->second);
        idreport::noteMerge(s_merges, other->second.identityId, other->second.report.sent(), kept->second.identityId);
        renameSessions(other->second.identityId, kept->second.identityId);
        Serial.printf("[RAND] %s is %s (macs:%u)\n", other->second.identityId, kept->second.identityId,
                      (unsigned)kept->second.macs.size());
        deviceIdentities.erase(other);
    }
    kept->second.device = link.root;
    kept->second.confidence = min(kept->second.confidence, kLinkConfidence[link.how]);
}

static bool readyToLink(const ProbeSession &session, uint32_t now) {
    const uint32_t age = now - session.startTime;
    return s_linker ? s_linker->decided(linkId(session.mac)) || age >= UNDECIDED_MS : age >= 2000;
}

// all: also those the linker has not decided yet.
static void linkPending(uint32_t now, bool all) {
    if (s_linker) {
        maclink::Result link;
        while ((link = s_linker->resolve(now)).changed) applyLink(link);
    }
    for (auto &entry : activeSessions) {
        ProbeSession &session = entry.second;
        if (session.linkedToIdentity || !sessionRotates(session)) continue;
        if (all ? now - session.startTime >= 2000 : readyToLink(session, now)) linkSessionToTrackBehavioral(session);
    }
}

// Before the saved identities are loaded, so that it never pushes them out.
static void startLinker() {
    std::lock_guard<std::mutex> lock(randMutex);
    if (s_linker) return;
    void *room = cacheHeapMakeRoom(sizeof(maclink::Linker), &randMutex, nullptr, nullptr) ? cacheHeapAlloc(sizeof(maclink::Linker)) : nullptr;
    if (!room) {
        Serial.printf("[RAND] No memory for the address linker (%u bytes): every address is its own identity\n", (unsigned)sizeof(maclink::Linker));
        return;
    }
    s_linker = new (room) maclink::Linker();
    s_linker->reset();
}

static void stopLinker() {
    std::lock_guard<std::mutex> lock(randMutex);
    if (!s_linker) return;
    s_linker->~Linker();
    cacheHeapRelease(s_linker);
    s_linker = nullptr;
}

void linkSessionToTrackBehavioral(ProbeSession& session) {
    if (session.linkedToIdentity) return; // bail if already linked
    
    // if (!isRandomizedMAC(session.mac)) return;
    
    // if (session.probeCount < 1) return; // let all though, for speed
    
    // std::lock_guard<std::mutex> lock(randMutex);
    
    String macStr = macFmt6(session.mac);
    uint32_t now = millis();
    
    bool sessionIsMinimal = isMinimalSignature(session.fingerprint);
    
    int16_t sessionRssiSum = std::accumulate(session.rssiReadings.begin(), session.rssiReadings.end(), int16_t{0});
    int8_t sessionAvgRssi = session.rssiReadings.size() > 0 ?
                            sessionRssiSum / static_cast<int>(session.rssiReadings.size()) :
                            session.rssiSum / max(1, static_cast<int>(session.probeCount));
    
    float sessionIntervalConsistency = 0.0f;
    if (session.probeCount >= 3) {
        uint32_t intervals[49];
        uint8_t intervalCount = 0;
        for (uint8_t i = 1; i < min(static_cast<uint8_t>(50), session.probeCount); i++) {
            if (session.probeTimestamps[i] > session.probeTimestamps[i-1]) {
                intervals[intervalCount++] = session.probeTimestamps[i] - session.probeTimestamps[i-1];
            }
        }
        if (intervalCount >= 2) {
            sessionIntervalConsistency = calculateIntervalConsistency(intervals, intervalCount);
        }
    }
    
    float sessionRssiConsistency = calculateRssiConsistency(
        session.rssiReadings.data(),
        min(static_cast<uint8_t>(20), static_cast<uint8_t>(session.rssiReadings.size()))
    );
    
    bool isBLE = (session.primaryChannel == 0);
    
    uint8_t globalMac[6];
    bool hasGlobalMac = false;
    if (!isBLE) {
        hasGlobalMac = detectGlobalMACLeak(session, globalMac);
    }
    
    if (!hasGlobalMac && session.hasGlobalMacLeak) {
        hasGlobalMac = true;
        memcpy(globalMac, session.globalMacLeaked, 6);
    }
    
    if (detect_isVerbose())
        Serial.printf("[RAND] Link eval %s: n:%d rssi:%d ic:%.2f rc:%.2f type:%s sig:%s\n",
                 macStr.c_str(), session.probeCount, sessionAvgRssi,
                 sessionIntervalConsistency, sessionRssiConsistency, isBLE ? "BLE" : "WiFi",
                 sessionIsMinimal ? "MIN" : "FULL");

    for (auto& ownerEntry : deviceIdentities) {
        DeviceIdentity& owner = ownerEntry.second;
        const bool ownsMac = std::any_of(owner.macs.begin(), owner.macs.end(),
            [&session](const MacAddress& m) {
                return memcmp(m.bytes.data(), session.mac, 6) == 0;
            });
        if (!ownsMac) continue;

        owner.lastSeen = now;
        if (!owner.device) owner.device = deviceOf(session.mac);
        owner.probeCount += session.probeCount;
        session.linkedToIdentity = true;
        strncpy(session.linkedIdentityId, owner.identityId, sizeof(session.linkedIdentityId) - 1);
        session.linkedIdentityId[sizeof(session.linkedIdentityId) - 1] = '\0';

        if (detect_isVerbose())
            Serial.printf("[RAND] Re-observed %s under %s (probes:%d)\n",
                          macStr.c_str(), owner.identityId, session.probeCount);
        return;
    }

    const uint32_t device = deviceOf(session.mac);
    const auto linked = findDevice(device);
    if (linked != deviceIdentities.end()) {
        DeviceIdentity& identity = linked->second;
        
        if(sessionIsMinimal && !identity.signature.hasMinimalSignature) {
            memcpy(identity.signature.ieFingerprintMinimal, session.fingerprint, sizeof(session.fingerprint));
            identity.signature.ieOrderMinimal = session.ieOrder;
            identity.signature.hasMinimalSignature = true;
        } else if(!sessionIsMinimal && !identity.signature.hasFullSignature) {
            memcpy(identity.signature.ieFingerprint, session.fingerprint, sizeof(session.fingerprint));
            identity.signature.ieOrder = session.ieOrder;
            identity.signature.hasFullSignature = true;
        }
        
        
        addMac(identity, MacAddress(session.mac));
        identity.device = device;
        identity.confidence = min(identity.confidence, kLinkConfidence[s_linker->howOf(linkId(session.mac))]);
        identity.observedSessions++;
        
        if (session.rssiReadings.size() > 0 && identity.signature.rssiHistoryCount < 20) {
            for (size_t i = 0; i < session.rssiReadings.size() && 
                 identity.signature.rssiHistoryCount < 20; i++) {
                identity.signature.rssiHistory[identity.signature.rssiHistoryCount++] = 
                    session.rssiReadings[i];
            }
        }
        
        if (session.probeCount >= 2 && identity.signature.intervalCount < 20) {
            for (uint8_t i = 1; i < min(static_cast<uint8_t>(50), session.probeCount) && 
                 identity.signature.intervalCount < 20; i++) {
                if (session.probeTimestamps[i] > session.probeTimestamps[i-1]) {
                    identity.signature.probeIntervals[identity.signature.intervalCount++] = 
                        session.probeTimestamps[i] - session.probeTimestamps[i-1];
                }
            }
        }
        
        if (sessionIntervalConsistency > 0.0f) {
            identity.signature.intervalConsistency = 
                (identity.signature.intervalConsistency * 0.7f) + (sessionIntervalConsistency * 0.3f);
        }
        
        if (sessionRssiConsistency > 0.0f) {
            identity.signature.rssiConsistency = 
                (identity.signature.rssiConsistency * 0.7f) + (sessionRssiConsistency * 0.3f);
        }
        
        if (!isBLE && session.seqNumValid) {
            identity.lastSequenceNum = session.lastSeqNum;
            identity.sequenceValid = true;
        }
        
        if (hasGlobalMac && !identity.hasKnownGlobalMac) {
            memcpy(identity.knownGlobalMac, globalMac, 6);
            identity.hasKnownGlobalMac = true;
        }
        
        identity.signature.channelBitmap |= session.channelMask;
        identity.lastSeen = now;
        identity.probeCount += session.probeCount;
        if (identity.primaryChannel == 0 && session.primaryChannel != 0) {
            identity.primaryChannel = session.primaryChannel;
        }
        if (identity.probedSSID[0] == '\0' && session.probedSSID[0] != '\0') {
            strncpy(identity.probedSSID, session.probedSSID, sizeof(identity.probedSSID) - 1);
            identity.probedSSID[sizeof(identity.probedSSID) - 1] = '\0';
        }
        if (identity.deviceName[0] == '\0' && session.deviceName[0] != '\0') {
            strncpy(identity.deviceName, session.deviceName, sizeof(identity.deviceName) - 1);
            identity.deviceName[sizeof(identity.deviceName) - 1] = '\0';
        }
        if (identity.mfrDataLen == 0 && session.mfrDataLen > 0) {
            identity.mfrDataLen = session.mfrDataLen;
            memcpy(identity.mfrData, session.mfrData, session.mfrDataLen);
        }
        {
            int8_t mn = identity.rssiMin, mx = identity.rssiMax;
            size_t cnt = session.rssiReadings.size();
            if (cnt > 0) {
                int16_t sum = 0;
                for (auto r : session.rssiReadings) { sum += r; if (r < mn) mn = r; if (r > mx) mx = r; }
                identity.rssiMin = mn; identity.rssiMax = mx;
                identity.rssiAvg = static_cast<int8_t>((identity.rssiAvg + static_cast<int8_t>(sum / static_cast<int16_t>(cnt))) / 2);
            }
        }

        session.linkedToIdentity = true;
        strncpy(session.linkedIdentityId, identity.identityId, sizeof(session.linkedIdentityId) - 1);
        session.linkedIdentityId[sizeof(session.linkedIdentityId) - 1] = '\0';

        Serial.printf("[RAND] Linked %s -> %s (macs:%u conf:%.2f sig:%s)\n",
                     macStr.c_str(), identity.identityId, (unsigned)identity.macs.size(), identity.confidence,
                     sessionIsMinimal ? "MIN" : "FULL");
        
     } else {
        for (const auto& existingEntry : deviceIdentities) {
            const DeviceIdentity& existingIdentity = existingEntry.second;
            const bool macMatches = std::any_of(existingIdentity.macs.begin(), existingIdentity.macs.end(),
                [&](const auto& m) { return memcmp(m.bytes.data(), session.mac, 6) == 0; });
            if (macMatches) {
                if (detect_isVerbose())
                    Serial.printf("[RAND] MAC %s already in %s, skipping new identity\n",
                            macStr.c_str(), existingIdentity.identityId);
                return;
            }
        }
        
        DeviceIdentity newIdentity{};
        memset(newIdentity.deviceName, 0, sizeof(newIdentity.deviceName));
        memset(newIdentity.probedSSID, 0, sizeof(newIdentity.probedSSID));
        memset(newIdentity.mfrData, 0, sizeof(newIdentity.mfrData));
        memset(&newIdentity.signature, 0, sizeof(newIdentity.signature));
        String identityId = generateTrackId();
        strncpy(newIdentity.identityId, identityId.c_str(), sizeof(newIdentity.identityId) - 1);
        newIdentity.identityId[sizeof(newIdentity.identityId) - 1] = '\0';

        newIdentity.macs.push_back(MacAddress(session.mac));
        newIdentity.isBLE = isBLE;
        newIdentity.device = device;
        strncpy(newIdentity.deviceName, session.deviceName, sizeof(newIdentity.deviceName) - 1);
        newIdentity.deviceName[sizeof(newIdentity.deviceName) - 1] = '\0';
        strncpy(newIdentity.probedSSID, session.probedSSID, sizeof(newIdentity.probedSSID) - 1);
        newIdentity.probedSSID[sizeof(newIdentity.probedSSID) - 1] = '\0';
        newIdentity.mfrDataLen = session.mfrDataLen;
        if (session.mfrDataLen > 0) memcpy(newIdentity.mfrData, session.mfrData, session.mfrDataLen);
        newIdentity.primaryChannel = session.primaryChannel;
        newIdentity.probeCount = session.probeCount;
        {
            int16_t sum = 0;
            int8_t mn = 0, mx = 0;
            size_t cnt = session.rssiReadings.size();
            if (cnt > 0) {
                mn = mx = session.rssiReadings[0];
                for (auto r : session.rssiReadings) { sum += r; if (r < mn) mn = r; if (r > mx) mx = r; }
            }
            newIdentity.rssiAvg = cnt > 0 ? static_cast<int8_t>(sum / static_cast<int16_t>(cnt)) : session.rssiMin;
            newIdentity.rssiMin = cnt > 0 ? mn : session.rssiMin;
            newIdentity.rssiMax = cnt > 0 ? mx : session.rssiMax;
        }
        newIdentity.lastSequenceNum = 0;
        newIdentity.sequenceValid = false;
        newIdentity.hasKnownGlobalMac = false;

        if(sessionIsMinimal) {
            memcpy(newIdentity.signature.ieFingerprintMinimal, session.fingerprint, sizeof(session.fingerprint));
            newIdentity.signature.ieOrderMinimal = session.ieOrder;
            newIdentity.signature.hasMinimalSignature = true;
            newIdentity.signature.hasFullSignature = false;
        } else {
            memcpy(newIdentity.signature.ieFingerprint, session.fingerprint, sizeof(session.fingerprint));
            newIdentity.signature.ieOrder = session.ieOrder;
            newIdentity.signature.hasFullSignature = true;
            newIdentity.signature.hasMinimalSignature = false;
        }
        
        
        newIdentity.signature.rssiHistoryCount = 0;
        for (size_t i = 0; i < session.rssiReadings.size() && newIdentity.signature.rssiHistoryCount < 20; i++) {
            newIdentity.signature.rssiHistory[newIdentity.signature.rssiHistoryCount++] = 
                session.rssiReadings[i];
        }
        
        newIdentity.signature.intervalCount = 0;
        for (uint8_t i = 1; i < min(static_cast<uint8_t>(50), session.probeCount) && 
             newIdentity.signature.intervalCount < 20; i++) {
            if (session.probeTimestamps[i] > session.probeTimestamps[i-1]) {
                newIdentity.signature.probeIntervals[newIdentity.signature.intervalCount++] = 
                    session.probeTimestamps[i] - session.probeTimestamps[i-1];
            }
        }
        
        newIdentity.signature.intervalConsistency = sessionIntervalConsistency;
        newIdentity.signature.rssiConsistency = sessionRssiConsistency;
        newIdentity.signature.channelBitmap = session.channelMask;
        
        if (!isBLE && session.seqNumValid) {
            newIdentity.lastSequenceNum = session.lastSeqNum;
            newIdentity.sequenceValid = true;
        }
        
        if (hasGlobalMac) {
            memcpy(newIdentity.knownGlobalMac, globalMac, 6);
            newIdentity.hasKnownGlobalMac = true;
        }
        
        newIdentity.firstSeen = now;
        newIdentity.lastSeen = now;
        newIdentity.confidence = s_linker ? kLinkConfidence[s_linker->howOf(linkId(session.mac))] : 1.0f;
        newIdentity.sessionCount = 1;
        newIdentity.observedSessions = 1;

        if (cacheHeapMakeRoom(kIdentityBytes, &randMutex, randShedIdentities, nullptr)) {
            deviceIdentities[macStr] = newIdentity;
        } else {
            archiveIdentity(newIdentity);
            randNoteMoved(1);
        }

        session.linkedToIdentity = true;
        strncpy(session.linkedIdentityId, newIdentity.identityId, sizeof(session.linkedIdentityId) - 1);
        session.linkedIdentityId[sizeof(session.linkedIdentityId) - 1] = '\0';

        // Phase 3.4: CYT hostile-recon scoring — feed new identity into detect module.
        // Score components:
        //   - persistence: identity seen >=3 probe bursts (+30) — set on session-link later
        //   - probe pattern: probed for SSID from PNL (+20) when probedSSID != "" and not allowlisted
        //   - channel-sequence fingerprint match: +25 (handled inside detect from sig db)
        //   - spatial correlation: +25 (handled by mesh quorum)
        {
            uint8_t add = 0;
            char reasonBuf[64] = {0};
            if (session.probedSSID[0] != 0) {
                add += 20;
                strncat(reasonBuf, "directed_probe", sizeof(reasonBuf) - strlen(reasonBuf) - 1);
            }
            if (session.probeCount >= 10) {
                add += 10;
                if (reasonBuf[0]) strncat(reasonBuf, ",", sizeof(reasonBuf) - strlen(reasonBuf) - 1);
                strncat(reasonBuf, "high_probe_count", sizeof(reasonBuf) - strlen(reasonBuf) - 1);
            }
            if (add > 0) recon_updateFromProbeSession(newIdentity.identityId, add, reasonBuf);
        }

        {
            uint32_t pgHash = pg_computeHashFromBytes(
                reinterpret_cast<const uint8_t*>(session.fingerprint),
                session.ieOrder.ieTypes, session.ieOrder.ieCount,
                nullptr, 0);
            pg_announceLocalIdentity(pgHash, newIdentity.identityId, sessionAvgRssi);
        }

        Serial.printf("[RAND] New %s from %s (n:%d rssi:%d ic:%.2f type:%s sig:%s)\n",
                     newIdentity.identityId, macStr.c_str(), session.probeCount, 
                     sessionAvgRssi, sessionIntervalConsistency, isBLE ? "BLE" : "WiFi",
                     sessionIsMinimal ? "MIN" : "FULL");
    }
}

void cleanupStaleSessions() {
    std::lock_guard<std::mutex> lock(randMutex);
    uint32_t now = millis();
    std::vector<String> toRemove;
    
    for (auto& entry : activeSessions) {
        uint32_t age = now - entry.second.lastSeen;
        
        if (age > SESSION_END_TIMEOUT) {
            linkSessionToTrackBehavioral(entry.second);
            
            if (age > SESSION_CLEANUP_AGE) {
                toRemove.push_back(entry.first);
            }
        }
    }
    
    for (const auto& key : toRemove) {
        activeSessions.erase(key);
    }
}

void cleanupStaleTracks() {
    std::lock_guard<std::mutex> lock(randMutex);
    uint32_t now = millis();
    std::vector<String> toRemove;
    
    for (const auto& entry : deviceIdentities) {
        const uint32_t seen = entry.second.lastSeen;
        if ((seen != 0 && now - seen > TRACK_STALE_TIME) || (seen == 0 && now > TRACK_STALE_TIME)) {
            toRemove.push_back(entry.first);
        }
    }

    for (const auto& key : toRemove) {
        archiveIdentity(deviceIdentities[key]);
        deviceIdentities.erase(key);
    }
    if (!toRemove.empty() && s_randArchive.flush()) {
        g_sdRecordsMoved += (uint32_t)toRemove.size();
        Serial.printf("[RAND] Moved %u identities not seen for 24 hours to SD\n", (unsigned)toRemove.size());
    }
}

void resetRandomizationDetection() {
    {
        std::lock_guard<std::mutex> lock(randMutex);
        activeSessions.clear();
        deviceIdentities.clear();
        identityIdCounter = 0;
        s_randArchive.discard();
    }
    for (const char *p : {RAND_IDENTITIES_FILE, RAND_IDENTITIES_BAK, RAND_IDENTITIES_TMP, kRandArchivePath}) SafeSD::remove(p);
    rebuildIdentityMacSnapshot();
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        if (antihunter::lastResults.find("MAC Randomization Detection Results") != antihunter::ResultsText::npos)
            antihunter::lastResults = "MAC Randomization Detection Results\nActive Sessions: 0\nDevice Identities: 0\n";
    }
    Serial.println("[RAND] Reset: cleared identities + wiped " RAND_IDENTITIES_FILE);
}

static String sanitizeAscii(const char *s, size_t maxLen) {
    String out;
    out.reserve(maxLen);
    for (size_t i = 0; i < maxLen && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c <= 0x7E && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&') {
            out += (char)c;
        }
    }
    return out;
}

namespace {
struct ResultsAppender {
    antihunter::ResultsText &out;
    ResultsAppender &operator+=(const String &s) { out.append(s.c_str(), s.length()); return *this; }
    ResultsAppender &operator+=(const char *s) { out.append(s); return *this; }
};
}

void getRandomizationResults(antihunter::ResultsText &out) {
    std::lock_guard<std::mutex> lock(randMutex);

    const size_t renderableCount = std::count_if(deviceIdentities.begin(), deviceIdentities.end(),
        [](const auto& entry) { return entry.second.identityId[0] != '\0'; });
    const size_t identityCount = renderableCount;
    const size_t estPerIdentity = 512;
    const size_t reserveBytes = 1024 + std::min<size_t>(identityCount, 100) * estPerIdentity;

    out.clear();
    out.reserve(reserveBytes);
    ResultsAppender results{out};
    results += scanning.load() ? "MAC Randomization Detection Results (IN PROGRESS)\n"
                               : "MAC Randomization Detection Results\n";
    results += "Active Sessions: " + String(activeSessions.size()) + "\n";
    results += "Device Identities: " + String(identityCount) + "\n\n";

    if (!activeSessions.empty()) {
        uint32_t wifiPending = 0, blePending = 0;
        for (const auto& e : activeSessions) {
            if (e.second.primaryChannel == 0 && e.second.channelMask == 0) blePending++;
            else wifiPending++;
        }
        results += "Pending Sessions: WiFi " + String(wifiPending) + " BLE " + String(blePending) + "\n\n";

        const int MAX_PREVIEW = 10;
        int previewCount = 0;
        for (const auto& e : activeSessions) {
            if (previewCount++ >= MAX_PREVIEW) break;
            const ProbeSession& s = e.second;
            int8_t avgRssi = (s.probeCount > 0) ? (s.rssiSum / static_cast<int>(s.probeCount)) : s.rssiSum;
            bool isBLE = (s.primaryChannel == 0 && s.channelMask == 0);
            results += "Live session: " + macFmt6(s.mac);
            results += isBLE ? " BLE" : " WiFi";
            results += " probes=" + String(s.probeCount);
            results += " rssi=" + String(avgRssi);
            if (!isBLE && s.primaryChannel > 0) {
                results += " ch=" + String(s.primaryChannel);
            }
            results += "\n";
        }
        if (activeSessions.size() > MAX_PREVIEW) {
            results += "... (+" + String(activeSessions.size() - MAX_PREVIEW) + " more sessions)\n";
        }
        results += "\n";
    }

    const int MAX_IDENTITIES = 100;
    int count = 0;

    std::vector<const DeviceIdentity*> ranked;
    ranked.reserve(deviceIdentities.size());
    for (const auto& entry : deviceIdentities) {
        if (entry.second.identityId[0] != '\0') ranked.push_back(&entry.second);
    }
    std::sort(ranked.begin(), ranked.end(), [](const DeviceIdentity* a, const DeviceIdentity* b) {
        if (a->macs.size() != b->macs.size()) return a->macs.size() > b->macs.size();
        if (a->hasKnownGlobalMac != b->hasKnownGlobalMac) return a->hasKnownGlobalMac;
        if (a->confidence != b->confidence) return a->confidence > b->confidence;
        return a->probeCount > b->probeCount;
    });

    auto ssidKeyOf = [](const DeviceIdentity* idp) -> String {
        if (!idp->isBLE && idp->probedSSID[0] != '\0')
            return sanitizeAscii(idp->probedSSID, sizeof(idp->probedSSID));
        return String();
    };
    std::vector<String> groupOrder;
    std::map<String, std::vector<const DeviceIdentity*>> ssidGroups;
    for (const DeviceIdentity* idp : ranked) {
        String key = ssidKeyOf(idp);
        if (ssidGroups.find(key) == ssidGroups.end()) groupOrder.push_back(key);
        ssidGroups[key].push_back(idp);
    }
    std::vector<const DeviceIdentity*> ordered;
    ordered.reserve(ranked.size());
    for (const String& gkey : groupOrder)
        for (const DeviceIdentity* idp : ssidGroups[gkey]) ordered.push_back(idp);

    String currentGroup;
    bool groupStarted = false;
    for (const DeviceIdentity* idp : ordered) {
        if (count++ >= MAX_IDENTITIES) {
            results += "... (showing top " + String(MAX_IDENTITIES) + " of " +
                      String(ranked.size()) + " identities)\n";
            break;
        }

        const DeviceIdentity& identity = *idp;

        String gkey = ssidKeyOf(idp);
        if (!groupStarted || gkey != currentGroup) {
            currentGroup = gkey;
            groupStarted = true;
            results += "\n=== SSID: " + (gkey.length() ? gkey : String("(none / BLE)")) +
                      " — " + String((unsigned)ssidGroups[gkey].size()) + " identities ===\n";
        }

        if (identity.identityId[0] == '\0') {
            Serial.printf("[RAND] WARN: skipping identity with empty identityId (anchor=%s)\n",
                          !identity.macs.empty() ? macFmt6(identity.macs[0].bytes.data()).c_str() : "?");
            continue;
        }
        
        results += "Track ID: " + String(identity.identityId) + "\n";
        results += "  Type: " + String(identity.isBLE ? "BLE" : "WiFi") + "\n";
        String vendorName;
        if (identity.isBLE && identity.mfrDataLen >= 2) {
            uint16_t vcid = static_cast<uint16_t>(identity.mfrData[0]) | (static_cast<uint16_t>(identity.mfrData[1]) << 8);
            const char *bv = lookupBleCompany(vcid);
            if (bv) vendorName = bv;
        }
        if (vendorName.length() == 0 && identity.hasKnownGlobalMac) {
            const char *ov = lookupOuiVendor(identity.knownGlobalMac);
            if (ov) vendorName = ov;
        }
        if (vendorName.length() == 0 && !identity.macs.empty()) {
            const char *av = lookupOuiVendor(identity.macs[0].bytes.data());
            if (av) vendorName = av;
        }
        if (vendorName.length() > 0) results += "  Vendor: " + vendorName + "\n";
        if (identity.deviceName[0] != '\0') {
            String name = sanitizeAscii(identity.deviceName, sizeof(identity.deviceName));
            if (name.length() > 0) results += "  Name: " + name + "\n";
        }
        if (!identity.isBLE && identity.probedSSID[0] != '\0') {
            String ssid = sanitizeAscii(identity.probedSSID, sizeof(identity.probedSSID));
            if (ssid.length() > 0) results += "  SSID: " + ssid + "\n";
        }
        if (identity.isBLE && identity.mfrDataLen >= 2) {
            uint16_t cid = static_cast<uint16_t>(identity.mfrData[0]) | (static_cast<uint16_t>(identity.mfrData[1]) << 8);
            results += "  Vendor CID: 0x" + String(cid, HEX) + "\n";
            String hex;
            for (uint8_t b = 0; b < identity.mfrDataLen; b++) {
                if (identity.mfrData[b] < 0x10) hex += "0";
                hex += String(identity.mfrData[b], HEX);
                if (b < identity.mfrDataLen - 1) hex += ":";
            }
            results += "  Mfr data: " + hex + "\n";
        }
        results += "  RSSI: avg " + String(identity.rssiAvg) + " dBm  min " +
                   String(identity.rssiMin) + "  max " + String(identity.rssiMax) + "\n";
        if (identity.primaryChannel > 0) {
            results += "  Channel: " + String(identity.primaryChannel) + "\n";
        }
        results += "  Probes: " + String(identity.probeCount) + "\n";
        results += "  MACs linked: " + String(identity.macs.size()) + "\n";
        results += "  Confidence: " + String(identity.confidence, 2) + "\n";
        results += "  Sessions: " + String(identity.observedSessions) + "\n";
        results += "  Signatures: ";
        if (identity.signature.hasFullSignature) results += "Full ";
        if (identity.signature.hasMinimalSignature) results += "Minimal ";
        if (!identity.signature.hasFullSignature && !identity.signature.hasMinimalSignature) results += "None ";
        results += "\n";
        results += "  Interval consistency: " + String(identity.signature.intervalConsistency, 2) + "\n";
        results += "  RSSI consistency: " + String(identity.signature.rssiConsistency, 2) + "\n";
        results += "  Channels: " + String(countChannels(identity.signature.channelBitmap)) + "\n";

        if (identity.sequenceValid) {
            results += "  Sequence tracking: Active (last:" + String(identity.lastSequenceNum) + ")\n";
        }

        uint32_t firstAge = (millis() - identity.firstSeen) / 1000;
        uint32_t lastAge  = (millis() - identity.lastSeen)  / 1000;
        results += "  First seen: " + String(firstAge) + "s ago\n";
        results += "  Last seen: "  + String(lastAge)  + "s ago\n";

        if (identity.hasKnownGlobalMac) {
            results += "  Real MAC: " + macFmt6(identity.knownGlobalMac) + "\n";
        }

        if (identity.macs.size() > 0) {
            results += "  Anchor MAC: " + macFmt6(identity.macs[0].bytes.data()) + "\n";
        }

        results += "  MACs: ";
        for (size_t i = 0; i < min(static_cast<size_t>(5), identity.macs.size()); i++) {
            results += macFmt6(identity.macs[i].bytes.data());
            if (i < min(static_cast<size_t>(5), identity.macs.size()) - 1) results += ", ";
        }
        if (identity.macs.size() > 5) {
            results += " (+" + String(identity.macs.size() - 5) + " more)";
        }
        results += "\n\n";
    }
}

static uint32_t reportIdentities(bool last, bool fixesOnly, bool *unsent = nullptr) {
    uint32_t added = 0;
    bool left = false;
    const uint32_t now = millis();
    for (auto &entry : deviceIdentities) {
        DeviceIdentity &identity = entry.second;
        const bool known = identity.report.sent();
        if (identity.macs.empty() || (fixesOnly && !known)) continue;
        const uint8_t *anchor = identity.macs[0].bytes.data();
        if (!identity.report.due(anchor, identity.macs.size(), now, last)) continue;
        String msg = getNodeId() + ": IDENTITY:" + String(identity.identityId);
        msg += identity.isBLE ? " B " : " W ";
        msg += "MACs:" + String(identity.macs.size());
        msg += " Conf:" + String(identity.confidence, 2);
        msg += " Sess:" + String(identity.observedSessions);
        msg += " Anchor:" + macFmt6(anchor);
        if (msg.length() > MAX_MESH_SIZE) continue;
        if (!meshEnqueue(msg)) {
            left = true;
            if (last) break;
            continue;
        }
        identity.report.note(anchor, identity.macs.size(), now);
        if (!known) added++;
    }
    if (!left) {
        idreport::sendMerges(s_merges, [](const idreport::Merge &m) {
            return meshEnqueue(getNodeId() + ": IDENTITY_MERGED:" + String(m.from) + " INTO:" + String(m.into));
        });
    }
    if (unsent) *unsent = left || !s_merges.empty();
    return added;
}

static uint32_t reportLastIdentities(bool fixesOnly) {
    uint32_t added = 0;
    const uint32_t start = millis();
    for (;;) {
        bool unsent = false;
        {
            std::lock_guard<std::mutex> lock(randMutex);
            added += reportIdentities(true, fixesOnly, &unsent);
        }
        if (!unsent || triangulationActive.load() || millis() - start >= LAST_REPORT_WAIT_MS) return added;
        vTaskDelay(pdMS_TO_TICKS(250));
    }
}

void randomizationDetectionTask(void *pv) {
    sentinel_kill();
    int duration = static_cast<int>(reinterpret_cast<intptr_t>(static_cast<int*>(pv)));
    bool forever = (duration <= 0);
    scanSetCountdown(duration, forever);

    Serial.printf("[RAND] Starting detection for %s\n", forever ? "forever" : (String(duration) + "s").c_str());

#ifdef ARDUINO_XIAO_ESP32C5
    probeQueueCreate(16);
    for (size_t depth = 64; !authFrameQueue && depth >= 8; depth /= 2)
        authFrameQueue = xQueueCreateWithCaps(depth, sizeof(AuthFrameEvent), AH_ISR_QUEUE_CAPS);
#endif
    if (!probeRequestQueue || !authFrameQueue) {
#ifdef ARDUINO_XIAO_ESP32C5
        Serial.printf("[RAND] FATAL: queues not allocated (probe=%p auth=%p heap=%u), aborting\n",
                      probeRequestQueue, authFrameQueue, ESP.getFreeHeap());
        releaseProbeQueue();
        releaseAuthFrameQueue();
#else
        Serial.printf("[RAND] FATAL: queues not allocated at boot (probe=%p auth=%p heap=%u), aborting\n",
                      probeRequestQueue, authFrameQueue, ESP.getFreeHeap());
#endif
        {
            std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
            antihunter::lastResults = "Randomization detection failed - out of memory\n";
        }
        sendToSerial1(getNodeId() + ": RANDOMIZATION_ACK:FAILED", true);
        scanning = false;
        workerTaskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }
    xQueueReset(probeRequestQueue);
    xQueueReset(authFrameQueue);
    if (bleAdvQueue) xQueueReset(bleAdvQueue);

    {
        uint32_t waitStart = millis();
        while (meshTxDraining.load() && (millis() - waitStart) < 8000) {
            vTaskDelay(pdMS_TO_TICKS(100));
        }
        if (meshTxDraining.load()) {
            Serial.println("[RAND] Abort: prior mesh drain >8s");
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = "Randomization detection failed - prior scan drain timeout\n";
            }
            sendToSerial1(getNodeId() + ": RANDOMIZATION_ACK:FAILED", true);
            scanning = false;
            workerTaskHandle = nullptr;
            vTaskDelete(nullptr);
            return;
        }
    }

    {
        std::lock_guard<std::mutex> lock(randMutex);
        activeSessions.clear();
        randMovedToSd = 0;
    }
    cacheHeapAddShedder(&randMutex, randShedFromOtherCache, nullptr);
    startLinker();
    loadDeviceIdentities();
    cleanupStaleTracks();
    rebuildIdentityMacSnapshot();
    {
        std::lock_guard<std::mutex> lock(randMutex);
        Serial.printf("[RAND] Loaded %u persistent identities after stale cleanup (internal:%u psram:%u)\n",
                      (unsigned)deviceIdentities.size(),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    }

    uint32_t identitiesSent = 0;
    {
        std::lock_guard<std::mutex> lock(randMutex);
        s_merges.clear();
        for (auto &entry : deviceIdentities) {
            DeviceIdentity &identity = entry.second;
            if (!identity.macs.empty()) identity.report.note(identity.macs[0].bytes.data(), identity.macs.size(), millis());
        }
        identitiesSent = deviceIdentities.size();
    }
    Serial.printf("[RAND] Marked %u persistent identities as already-transmitted (skip on mesh)\n",
                  (unsigned)identitiesSent);

    Serial.println("[RAND] Starting radios...");
    vTaskDelay(pdMS_TO_TICKS(100));

    if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
        if (currentScanMode == SCAN_WIFI) radioReleaseBLE();
        if (!radioStartSTA()) {
            Serial.println("[RAND] Abort: WiFi radio start failed");
            radioStopSTA();
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = "Randomization detection failed - WiFi radio start error\n";
            }
            sendToSerial1(getNodeId() + ": RANDOMIZATION_ACK:FAILED", true);
            stopLinker();
            scanning = false;
            workerTaskHandle = nullptr;
            vTaskDelete(nullptr);
            return;
        }
        vTaskDelay(pdMS_TO_TICKS(200));
        if (currentScanMode == SCAN_BOTH && !pBLEScan) {
            Serial.println("[RAND] Abort: BLE init failed in WiFi+BLE mode");
            radioStopSTA();
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = "Randomization detection failed - BLE init error\n";
            }
            sendToSerial1(getNodeId() + ": RANDOMIZATION_ACK:FAILED", true);
            stopLinker();
            scanning = false;
            workerTaskHandle = nullptr;
            vTaskDelete(nullptr);
            return;
        }
    } else if (currentScanMode == SCAN_BLE) {
        vTaskDelay(pdMS_TO_TICKS(100));
        if (!radioStartBLEChecked()) {
            Serial.println("[RAND] Abort: BLE init failed in BLE-only mode");
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = "Randomization detection failed - BLE init error\n";
            }
            sendToSerial1(getNodeId() + ": RANDOMIZATION_ACK:FAILED", true);
            stopLinker();
            scanning = false;
            workerTaskHandle = nullptr;
            vTaskDelete(nullptr);
            return;
        }
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    g_probeQueueDrops = 0;
    
    
    // A device scan that failed to start leaves this on, and its frames carry no time.
    probeDetectionEnabled = false;
    Serial.println("[RAND] Enabling detection...");
    randomizationDetectionEnabled = true;
    scanning = true;
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "MAC Randomization Detection Results\nActive Sessions: 0\nDevice Identities: 0\n\n(Starting...)\n";
    }

    uint32_t startTime = millis();
    uint32_t nextStatus = startTime + 5000;
    uint32_t nextCleanup = startTime + 10000;
    uint32_t nextTrackCleanup = startTime + 60000;
    uint32_t nextIdentitySave = startTime + RAND_IDENTITY_SAVE_MS;
    uint32_t nextResultsUpdate = startTime + 1000;
    size_t lastWrittenIdentityCount = SIZE_MAX;
    uint32_t lastBLEScan = 0;
    uint32_t lastMeshUpdate = 0;
    uint32_t lastLinkStep = 0;
    uint32_t lastBleWindow = 0;
    uint32_t nextBleWindow = 0;
    uint32_t advsDrained = 0;
    const uint32_t MESH_IDENTITY_UPDATE_INTERVAL = 5000;
    const uint32_t BLE_SCAN_INTERVAL = rfConfig.bleScanInterval;

    while ((forever && !stopRequested) ||
           (!forever && (millis() - startTime) < static_cast<uint32_t>(duration * 1000) && !stopRequested)) {

        if (authFrameQueue) {
            AuthFrameEvent authEvt;
            while (xQueueReceive(authFrameQueue, &authEvt, 0) == pdTRUE) {
                correlateAuthFrameToRandomizedSession(authEvt.mac, authEvt.rssi,
                                                     authEvt.channel,
                                                     authEvt.payload, authEvt.len);
            }
        }

        if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
            ProbeRequestEvent event;
            int processedCount = 0;
            const UBaseType_t waiting = probeRequestQueue ? uxQueueMessagesWaiting(probeRequestQueue) : 0;

            while (probeRequestQueue && (UBaseType_t)processedCount < waiting && xQueueReceive(probeRequestQueue, &event, 0) == pdTRUE) {
                processedCount++;
                
                String macStr = macFmt6(event.mac);
                uint32_t now = millis();
                
                std::lock_guard<std::mutex> lock(randMutex);
                hearFrame(event.mac, false, !isRandomizedMAC(event.mac), event.payload, event.payloadLen, event.rssi, event.heardOn, event.ms);
                
                bool isSession = activeSessions.find(macStr) != activeSessions.end();

                if (!isSession) {
                    ProbeSession session;
                    memcpy(session.mac, event.mac, 6);
                    session.startTime = now;
                    session.lastSeen = now;
                    session.rssiSum = event.rssi;
                    session.rssiMin = event.rssi;
                    session.rssiMax = event.rssi;
                    session.probeCount = 1;
                    session.primaryChannel = event.channel;
                    session.channelMask = (event.channel < 32) ? (1u << event.channel) : 0u;
                    session.rssiReadings.push_back(event.rssi);
                    session.probeTimestamps[0] = now;
                    session.linkedToIdentity = false;
                    memset(session.linkedIdentityId, 0, sizeof(session.linkedIdentityId));
                    session.seqNumGaps = 0;
                    session.seqNumWraps = 0;
                    session.hasGlobalMacLeak = false;
                    session.avgProbeInterval = 0.0f;
                    session.intervalStdDev = 0.0f;
                    session.rssiVariance = 0.0f;
                    session.deviceName[0] = '\0';
                    session.probedSSID[0] = '\0';
                    session.mfrDataLen = 0;

                    if (event.payloadLen >= 24) {
                        session.lastSeqNum = extractSequenceNumber(event.payload, event.payloadLen);
                        session.seqNumValid = true;

                        const uint8_t *ieStart = event.payload + 24;
                        uint16_t ieLength = event.payloadLen - 24;
                        extractIEFingerprint(ieStart, ieLength, session.fingerprint);
                        extractIEOrderSignature(ieStart, ieLength, session.ieOrder);

                        if (ieLength >= 2 && ieStart[0] == 0 && ieStart[1] > 0 && ieStart[1] <= 32 &&
                            (uint16_t)(2 + ieStart[1]) <= ieLength) {
                            memcpy(session.probedSSID, ieStart + 2, ieStart[1]);
                            session.probedSSID[ieStart[1]] = '\0';
                        }
                    } else {
                        session.lastSeqNum = 0;
                        session.seqNumValid = false;
                        memset(session.fingerprint, 0, sizeof(session.fingerprint));
                        memset(&session.ieOrder, 0, sizeof(session.ieOrder));
                    }
                    
                    admitSession(macStr, session);
                    Serial.printf("[RAND] WiFi session %s rssi:%d\n", macStr.c_str(), event.rssi);
                    
                } else {
                    ProbeSession& session = activeSessions[macStr];
                    
                    if (session.primaryChannel == 0 && event.channel > 0) {
                        session.primaryChannel = event.channel;
                    }
                    if (event.channel < 32) session.channelMask |= (1u << event.channel);

                    if (session.probeCount < 50) {
                        session.probeTimestamps[session.probeCount] = now;
                    }
                    
                    if (event.payloadLen >= 24) {
                        uint16_t newSeqNum = extractSequenceNumber(event.payload, event.payloadLen);
                        
                        if (session.seqNumValid) {
                            uint16_t expectedNext = (session.lastSeqNum + 1) & 0x0FFF;
                            if (newSeqNum != expectedNext) {
                                if (newSeqNum < session.lastSeqNum) {
                                    session.seqNumWraps++;
                                } else {
                                    uint16_t gap = newSeqNum - session.lastSeqNum;
                                    if (gap > 10) {
                                        session.seqNumGaps++;
                                    }
                                }
                            }
                        }
                        
                        session.lastSeqNum = newSeqNum;
                        session.seqNumValid = true;
                    }
                    
                    session.lastSeen = now;
                    session.rssiMin = min(session.rssiMin, event.rssi);
                    session.rssiMax = max(session.rssiMax, event.rssi);
                    if (session.probeCount < UINT8_MAX) {
                        session.rssiSum += event.rssi;
                        session.probeCount++;
                    }
                    
                    if (session.rssiReadings.size() < 20) {
                        session.rssiReadings.push_back(event.rssi);
                    }
                }
            }
        }
        
        if ((currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) && pBLEScan && bleAdvQueue) {
#if AH_WEB_UI
            const bool phoneJoins = apJoinHoldActive();
#else
            constexpr bool phoneJoins = false;
#endif
            if (!phoneJoins && millis() - lastBleWindow >= nextBleWindow) {
                lastBleWindow = millis();
                nextBleWindow = BLE_SLOT_EVERY_MS + esp_random() % (BLE_SLOT_JITTER_MS + 1);
                if (pBLEScan->isScanning()) pBLEScan->stop();
                const bool longRange = bleLongRange.load() && esp_random() % BLE_SLOTS_PER_LONG_RANGE == 0;
                pBLEScan->setActiveScan(false);
                pBLEScan->setPhy(longRange ? NimBLEScan::SCAN_CODED : NimBLEScan::SCAN_1M);
                pBLEScan->setInterval(BLE_SLOT_WINDOW_MS);
                pBLEScan->setWindow(BLE_SLOT_WINDOW_MS);
                if (!pBLEScan->start(BLE_SLOT_MS, false)) Serial.println("[RAND] BLE scan did not start, retrying");
            }

            int drainedCount = 0;
            BleAdvEvent evt;
            const UBaseType_t advWaiting = uxQueueMessagesWaiting(bleAdvQueue);
            while ((UBaseType_t)drainedCount < advWaiting && xQueueReceive(bleAdvQueue, &evt, 0) == pdTRUE) {
                drainedCount++;

                uint8_t mac[6];
                memcpy(mac, evt.mac, 6);
                int8_t rssi = evt.rssi;

                String macStr = macFmt6(mac);
                uint32_t now = millis();

                std::lock_guard<std::mutex> lock(randMutex);
                hearFrame(mac, true, false, evt.payload, evt.payloadLen, rssi, 0, evt.ms);

                bool isSession = activeSessions.find(macStr) != activeSessions.end();

                if (!isSession) {
                    ProbeSession session;
                    memcpy(session.mac, mac, 6);
                    session.startTime = now;
                    session.lastSeen = now;
                    session.rssiSum = rssi;
                    session.rssiMin = rssi;
                    session.rssiMax = rssi;
                    session.probeCount = 1;
                    session.primaryChannel = 0;
                    session.channelMask = 0;
                    session.rssiReadings.push_back(rssi);
                    session.probeTimestamps[0] = now;
                    session.linkedToIdentity = false;
                    memset(session.linkedIdentityId, 0, sizeof(session.linkedIdentityId));
                    session.seqNumValid = false;
                    session.lastSeqNum = 0;
                    session.seqNumGaps = 0;
                    session.seqNumWraps = 0;
                    session.hasGlobalMacLeak = false;
                    session.avgProbeInterval = 0.0f;
                    session.intervalStdDev = 0.0f;
                    session.rssiVariance = 0.0f;

                    extractBLEFingerprintFromPayload(evt.payload, evt.payloadLen, session.fingerprint);
                    memset(&session.ieOrder, 0, sizeof(session.ieOrder));

                    strncpy(session.deviceName, evt.name, sizeof(session.deviceName) - 1);
                    session.deviceName[sizeof(session.deviceName) - 1] = '\0';
                    session.probedSSID[0] = '\0';
                    session.mfrDataLen = evt.mfrDataLen > sizeof(session.mfrData) ? sizeof(session.mfrData) : evt.mfrDataLen;
                    if (session.mfrDataLen > 0) {
                        memcpy(session.mfrData, evt.mfrData, session.mfrDataLen);
                    }

                    admitSession(macStr, session);
                    Serial.printf("[RAND] BLE session %s rssi:%d\n", macStr.c_str(), rssi);
                } else {
                    ProbeSession& session = activeSessions[macStr];

                    if (session.probeCount < 50) {
                        session.probeTimestamps[session.probeCount] = now;
                    }

                    session.lastSeen = now;
                    session.rssiMin = min(session.rssiMin, rssi);
                    session.rssiMax = max(session.rssiMax, rssi);
                    if (session.probeCount < UINT8_MAX) {
                        session.rssiSum += rssi;
                        session.probeCount++;
                    }

                    try {
                        if (session.rssiReadings.size() < 20) {
                            session.rssiReadings.push_back(rssi);
                        }
                        if (!session.linkedToIdentity && session.probeCount >= 2 && readyToLink(session, now)) {
                            linkSessionToTrackBehavioral(session);
                        }
                    } catch (const std::exception& e) {
                        Serial.printf("[RAND BLE] Exception: %s\n", e.what());
                    }
                }
            }

            advsDrained += drainedCount;
            if (millis() - lastBLEScan >= BLE_SCAN_INTERVAL) {
                lastBLEScan = millis();
                Serial.printf("[RAND BLE] Drained %u advs (q=%d)\n",
                              (unsigned)advsDrained, (int)uxQueueMessagesWaiting(bleAdvQueue));
                advsDrained = 0;
            }
        }
        
        if (s_linker && s_linker->busy() && millis() - lastLinkStep >= LINK_STEP_MS) {
            lastLinkStep = millis();
            std::lock_guard<std::mutex> lock(randMutex);
            applyLink(s_linker->step(lastLinkStep));
        }

        // Process all unlinked randomized sessions
        if (static_cast<int32_t>(millis() - nextStatus) >= 0) {
            uint32_t now = millis();
            {
                std::lock_guard<std::mutex> lock(randMutex);
                linkPending(now, false);
            }

            rebuildIdentityMacSnapshot();

            {
                std::lock_guard<std::mutex> lock(randMutex);
                Serial.printf("[RAND] Sessions:%d Identities:%d Heap:%lu PSRAM:%u Cache:%u/%u MovedToSD:%u QueueDrops:%u\n",
                            activeSessions.size(), deviceIdentities.size(), ESP.getFreeHeap(),
                            (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                            (unsigned)cacheHeapFreeBytes(), (unsigned)cacheHeapSize(), (unsigned)randMovedToSd,
                            (unsigned)g_probeQueueDrops.load());
            }

            nextStatus += 5000;
        }
        
        if (millis() - lastMeshUpdate >= MESH_IDENTITY_UPDATE_INTERVAL) {
            lastMeshUpdate = millis();

            std::lock_guard<std::mutex> lock(randMutex);
            identitiesSent += reportIdentities(false, false);
        }

        if (static_cast<int32_t>(millis() - nextResultsUpdate) >= 0 || deviceIdentities.size() != lastWrittenIdentityCount) {
            antihunter::ResultsText results;
            getRandomizationResults(results);
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults.swap(results);
            }
            nextResultsUpdate += 1000;
            lastWrittenIdentityCount = deviceIdentities.size();
        }
        

        if (static_cast<int32_t>(millis() - nextCleanup) >= 0) {
            cleanupStaleSessions();
            nextCleanup += 30000;
        }

        if (static_cast<int32_t>(millis() - nextTrackCleanup) >= 0) {
            cleanupStaleTracks();
            nextTrackCleanup += 60000;
        }

        if (static_cast<int32_t>(millis() - nextIdentitySave) >= 0) {
            saveDeviceIdentities();
            nextIdentitySave = millis() + RAND_IDENTITY_SAVE_MS;
        }

        vTaskDelay(pdMS_TO_TICKS(10));
    }

    {
        std::lock_guard<std::mutex> lock(randMutex);
        linkPending(millis(), true);
    }

    if (!stopRequested) {
        const uint32_t enqueued = reportLastIdentities(false);
        identitiesSent += enqueued;
        std::unique_lock<std::mutex> lock(randMutex);

        uint32_t totalIdentities = deviceIdentities.size();
        String summary = getNodeId() + ": RANDOMIZATION_DONE: Identities=" + String(totalIdentities) +
                        " Sessions=" + String(activeSessions.size()) +
                        " TX=" + String(identitiesSent);
        lock.unlock();
        meshEnqueueDone(summary);
        Serial.printf("[RAND] Detection complete: enqueued %u (total %u identities)\n",
                     enqueued, totalIdentities);
    }
    
    randomizationDetectionEnabled = false;

    radioStopSTA();
    bleApplyScanPhy();
    delay(100);

    if (!stopRequested) {
        Serial.println("[RAND] Processing remaining sessions (heap-gated)...");
        uint32_t linked = 0, skipped = 0;
        {
            std::lock_guard<std::mutex> lock(randMutex);
            uint32_t pending = 0;
            for (const auto& entry : activeSessions) {
                if (!entry.second.linkedToIdentity && sessionRotates(entry.second)) pending++;
            }
            for (auto& entry : activeSessions) {
                if (entry.second.linkedToIdentity || !sessionRotates(entry.second)) continue;
                if (stopRequested) break;
                if (heap_caps_get_free_size(MALLOC_CAP_INTERNAL) < 16384) {
                    skipped = pending - linked;
                    Serial.printf("[RAND] End-of-scan heap-gate hit (internal:%u), skipping %u remaining\n",
                                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL), (unsigned)skipped);
                    break;
                }
                linkSessionToTrackBehavioral(entry.second);
                linked++;
            }
        }
        Serial.printf("[RAND] End-of-scan linked %u, skipped %u (internal:%u psram:%u)\n",
                      linked, skipped,
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    } else {
        Serial.println("[RAND] Stopped — skipping end-of-scan processing");
    }

    stopLinker();
    saveDeviceIdentities();

    {
        antihunter::ResultsText randRes;
        getRandomizationResults(randRes);
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults.swap(randRes);
    }

    {
        std::lock_guard<std::mutex> lock(randMutex);
        activeSessions.clear();
    }

    if (stopRequested && meshEnabled) {
        const uint32_t waitStart = millis();
        while (stopMeshDrain.load() && millis() - waitStart < STOP_FLUSH_WAIT_MS) vTaskDelay(pdMS_TO_TICKS(20));
        reportLastIdentities(true);
    }

    scanning = false;
#ifdef ARDUINO_XIAO_ESP32C5
    releaseProbeQueue();
    releaseAuthFrameQueue();
#else
    if (probeRequestQueue) xQueueReset(probeRequestQueue);
    if (authFrameQueue)    xQueueReset(authFrameQueue);
#endif
    if (bleAdvQueue)       xQueueReset(bleAdvQueue);

    Serial.printf("[RAND] Complete (internal:%u psram:%u)\n",
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

// Storage
bool randArchiveFlushPending() {
    std::unique_lock<std::mutex> lock(randMutex, std::defer_lock);
    for (int i = 0; i < 200 && !lock.try_lock(); i++) vTaskDelay(pdMS_TO_TICKS(10));
    return lock.owns_lock() && s_randArchive.flush();
}

void saveDeviceIdentities() {
    if (!SafeSD::isAvailable()) return;

    {
        std::lock_guard<std::mutex> lock(randMutex);
        s_randArchive.flush();
    }

    std::vector<DeviceIdentity, CacheAllocator<DeviceIdentity>> snapshot;
    std::vector<uint8_t, CacheAllocator<uint8_t>> buf;
    size_t need = 0;
    bool sizing = true;
    auto append = [&buf, &need, &sizing](const void* p, size_t n) {
        if (sizing) {
            need += n;
            return;
        }
        const uint8_t* b = reinterpret_cast<const uint8_t*>(p);
        buf.insert(buf.end(), b, b + n);
    };

    const uint32_t kFormatMagic = 0x52414E34;
    uint32_t count = 0;
    auto serialize = [&]() {
        append(&kFormatMagic, sizeof(kFormatMagic));
        append(&count, sizeof(count));

        for (const auto& id : snapshot) {
            append(&id.identityId, sizeof(id.identityId));

            uint32_t macCount = id.macs.size();
            append(&macCount, sizeof(macCount));
            for (const auto& mac : id.macs) append(mac.bytes.data(), 6);

            append(&id.signature, sizeof(BehavioralSignature));
            append(&id.firstSeen, sizeof(id.firstSeen));
            append(&id.lastSeen, sizeof(id.lastSeen));
            append(&id.confidence, sizeof(id.confidence));
            append(&id.sessionCount, sizeof(id.sessionCount));
            append(&id.observedSessions, sizeof(id.observedSessions));
            append(&id.lastSequenceNum, sizeof(id.lastSequenceNum));
            append(&id.sequenceValid, sizeof(id.sequenceValid));
            append(&id.hasKnownGlobalMac, sizeof(id.hasKnownGlobalMac));
            append(&id.knownGlobalMac, sizeof(id.knownGlobalMac));
            append(&id.isBLE, sizeof(id.isBLE));

            append(&id.deviceName, sizeof(id.deviceName));
            append(&id.probedSSID, sizeof(id.probedSSID));
            append(&id.rssiAvg, sizeof(id.rssiAvg));
            append(&id.rssiMin, sizeof(id.rssiMin));
            append(&id.rssiMax, sizeof(id.rssiMax));
            append(&id.primaryChannel, sizeof(id.primaryChannel));
            append(&id.probeCount, sizeof(id.probeCount));
            append(&id.mfrData, sizeof(id.mfrData));
            append(&id.mfrDataLen, sizeof(id.mfrDataLen));
        }
    };

    try {
        {
            std::lock_guard<std::mutex> lock(randMutex);
            snapshot.reserve(deviceIdentities.size());
            std::transform(deviceIdentities.begin(), deviceIdentities.end(), std::back_inserter(snapshot),
                           [](const auto& entry) { return entry.second; });
        }
        count = snapshot.size();
        serialize();
        sizing = false;
        buf.reserve(need);
        serialize();
    } catch (const std::bad_alloc&) {
        Serial.printf("[RAND] Identities not saved: no memory for %u identities (%u bytes), previous file kept\n",
                      (unsigned)count, (unsigned)need);
        return;
    }

    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    File file = SafeSD::open(RAND_IDENTITIES_TMP, FILE_WRITE);
    SdWriter file_w(file);
    if (!file) {
        Serial.println("[RAND] Failed to open identities file for writing");
        return;
    }
    size_t written = file_w.write(buf.data(), buf.size());
    file.close();
    if (written != buf.size()) {
        Serial.printf("[RAND] Identities write short (%u of %u bytes), previous file kept\n",
                      (unsigned)written, (unsigned)buf.size());
        SafeSD::remove(RAND_IDENTITIES_TMP);
        return;
    }
    if (!sdCommitStaged(RAND_IDENTITIES_TMP, RAND_IDENTITIES_FILE, RAND_IDENTITIES_BAK, buf.size())) return;
    Serial.printf("[RAND] Saved %u identities to SD (fmt RAN4, %u bytes)\n", count, (unsigned)written);
}

static bool identitiesHeaderOk(const char *path) {
    if (!SafeSD::exists(path)) return false;
    File f = SafeSD::open(path, FILE_READ);
    if (!f) return false;
    uint32_t magic = 0, count = 0;
    const bool ok = f.read(reinterpret_cast<uint8_t *>(&magic), sizeof(magic)) == sizeof(magic) &&
                    magic == 0x52414E34 &&
                    f.read(reinterpret_cast<uint8_t *>(&count), sizeof(count)) == sizeof(count) &&
                    count <= f.size() / sizeof(BehavioralSignature);
    f.close();
    return ok;
}

void loadDeviceIdentities() {
    if (!SafeSD::isAvailable()) return;
    s_randArchive.reserve();
    const char *path = identitiesHeaderOk(RAND_IDENTITIES_FILE) ? RAND_IDENTITIES_FILE
                     : identitiesHeaderOk(RAND_IDENTITIES_BAK)  ? RAND_IDENTITIES_BAK : nullptr;
    if (!path) {
        if (SafeSD::exists(RAND_IDENTITIES_FILE)) {
            const String bad = String(RAND_IDENTITIES_FILE) + ".bad";
            SafeSD::rename(RAND_IDENTITIES_FILE, bad.c_str());
            Serial.printf("[RAND] %s unreadable and no usable backup, kept as %s\n", RAND_IDENTITIES_FILE, bad.c_str());
        }
        return;
    }

    std::lock_guard<std::mutex> lock(randMutex);

    deviceIdentities.clear();

    File file = SafeSD::open(path, FILE_READ);
    if (!file) {
        Serial.printf("[RAND] Failed to open %s\n", path);
        return;
    }

    const uint32_t kFormatMagic = 0x52414E34;
    uint32_t magic = 0;
    if (file.read(reinterpret_cast<uint8_t*>(&magic), sizeof(magic)) != sizeof(magic) || magic != kFormatMagic) {
        Serial.printf("[RAND] Old/unknown format (magic=0x%08X) in %s, not loaded\n", magic, path);
        file.close();
        return;
    }

    uint32_t count = 0;
    if (file.read(reinterpret_cast<uint8_t*>(&count), sizeof(count)) != sizeof(count)) {
        Serial.println("[RAND] Failed to read identity count");
        file.close();
        return;
    }
    
    if (count > file.size() / sizeof(BehavioralSignature)) {
        Serial.printf("[RAND] Invalid count: %u for %u bytes\n", count, (unsigned)file.size());
        file.close();
        return;
    }
    
    for (uint32_t i = 0; i < count; i++) {
        DeviceIdentity id{};
        memset(id.deviceName, 0, sizeof(id.deviceName));
        memset(id.probedSSID, 0, sizeof(id.probedSSID));
        memset(id.mfrData, 0, sizeof(id.mfrData));
        id.mfrDataLen = 0;
        id.primaryChannel = 0;
        id.probeCount = 0;
        id.rssiAvg = 0;
        id.rssiMin = 0;
        id.rssiMax = 0;

        if (file.read(reinterpret_cast<uint8_t*>(&id.identityId), sizeof(id.identityId)) != sizeof(id.identityId)) break;

        uint32_t macCount = 0;
        if (file.read(reinterpret_cast<uint8_t*>(&macCount), sizeof(macCount)) != sizeof(macCount)) break;
        
        if (macCount > MAX_LINKED_MACS_PER_IDENTITY) break;
        
        for (uint32_t j = 0; j < macCount; j++) {
            uint8_t macBytes[6];
            if (file.read(macBytes, 6) != 6) {
                file.close();
                return;
            }
            id.macs.push_back(MacAddress(macBytes));
        }
        
        if (file.read(reinterpret_cast<uint8_t*>(&id.signature), sizeof(BehavioralSignature)) != sizeof(BehavioralSignature)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.firstSeen), sizeof(id.firstSeen)) != sizeof(id.firstSeen)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.lastSeen), sizeof(id.lastSeen)) != sizeof(id.lastSeen)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.confidence), sizeof(id.confidence)) != sizeof(id.confidence)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.sessionCount), sizeof(id.sessionCount)) != sizeof(id.sessionCount)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.observedSessions), sizeof(id.observedSessions)) != sizeof(id.observedSessions)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.lastSequenceNum), sizeof(id.lastSequenceNum)) != sizeof(id.lastSequenceNum)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.sequenceValid), sizeof(id.sequenceValid)) != sizeof(id.sequenceValid)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.hasKnownGlobalMac), sizeof(id.hasKnownGlobalMac)) != sizeof(id.hasKnownGlobalMac)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.knownGlobalMac), sizeof(id.knownGlobalMac)) != sizeof(id.knownGlobalMac)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.isBLE), sizeof(id.isBLE)) != sizeof(id.isBLE)) break;

        if (file.read(reinterpret_cast<uint8_t*>(&id.deviceName), sizeof(id.deviceName)) != sizeof(id.deviceName)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.probedSSID), sizeof(id.probedSSID)) != sizeof(id.probedSSID)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.rssiAvg), sizeof(id.rssiAvg)) != sizeof(id.rssiAvg)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.rssiMin), sizeof(id.rssiMin)) != sizeof(id.rssiMin)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.rssiMax), sizeof(id.rssiMax)) != sizeof(id.rssiMax)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.primaryChannel), sizeof(id.primaryChannel)) != sizeof(id.primaryChannel)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.probeCount), sizeof(id.probeCount)) != sizeof(id.probeCount)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.mfrData), sizeof(id.mfrData)) != sizeof(id.mfrData)) break;
        if (file.read(reinterpret_cast<uint8_t*>(&id.mfrDataLen), sizeof(id.mfrDataLen)) != sizeof(id.mfrDataLen)) break;

        if (id.mfrDataLen > sizeof(id.mfrData)) id.mfrDataLen = sizeof(id.mfrData);
        {
            const uint8_t maxRssi = sizeof(id.signature.rssiHistory) / sizeof(id.signature.rssiHistory[0]);
            const uint8_t maxIvl  = sizeof(id.signature.probeIntervals) / sizeof(id.signature.probeIntervals[0]);
            if (id.signature.rssiHistoryCount > maxRssi) id.signature.rssiHistoryCount = maxRssi;
            if (id.signature.intervalCount > maxIvl) id.signature.intervalCount = maxIvl;
        }

        id.identityId[sizeof(id.identityId) - 1] = '\0';
        id.deviceName[sizeof(id.deviceName) - 1] = '\0';
        id.probedSSID[sizeof(id.probedSSID) - 1] = '\0';
        if (id.identityId[0] == '\0') {
            Serial.println("[RAND] WARN: skipping loaded identity with empty identityId");
            continue;
        }
        if (!id.macs.empty()) {
            uint32_t nowMs = millis();
            id.firstSeen = nowMs;
            id.lastSeen = 0;
            String key = macFmt6(id.macs[0].bytes.data());
            if (cacheHeapMakeRoom(kIdentityBytes, &randMutex, randShedIdentities, nullptr)) {
                deviceIdentities[key] = id;
            } else {
                archiveIdentity(id);
                randNoteMoved(1);
            }
            identityIdCounter = max(identityIdCounter, static_cast<uint32_t>(strtol(id.identityId + 2, nullptr, 16)));
        }
    }

    file.close();

    using MacOwnerMap = std::map<String, String, std::less<String>,
                                 PsramAllocator<std::pair<const String, String>>>;
    MacOwnerMap macOwner;
    for (const auto& entry : deviceIdentities) {
        if (entry.second.macs.empty()) continue;
        macOwner[macFmt6(entry.second.macs[0].bytes.data())] = entry.first;
    }
    for (const auto& entry : deviceIdentities) {
        for (const auto& m : entry.second.macs) {
            macOwner.try_emplace(macFmt6(m.bytes.data()), entry.first);
        }
    }
    uint32_t stripped = 0;
    for (auto& entry : deviceIdentities) {
        DeviceIdentity& id = entry.second;
        auto keepEnd = std::remove_if(id.macs.begin(), id.macs.end(),
            [&](const MacAddress& m) {
                auto owner = macOwner.find(macFmt6(m.bytes.data()));
                return owner != macOwner.end() && owner->second != entry.first;
            });
        const size_t drop = static_cast<size_t>(std::distance(keepEnd, id.macs.end()));
        if (drop > 0) {
            id.macs.erase(keepEnd, id.macs.end());
            stripped += drop;
            Serial.printf("[RAND] Dedup: %s dropped %u MAC(s) owned by another identity\n",
                          id.identityId, (unsigned)drop);
        }
    }

    Serial.printf("[RAND] Loaded %d identities (fmt RAN4), deduped %u MAC(s)\n",
                  deviceIdentities.size(), (unsigned)stripped);
}