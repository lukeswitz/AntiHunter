// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "identity_report.h"
#include <Arduino.h>
#include <map>
#include <set>
#include <vector>
#include <array>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include <mutex>
#include <atomic>
#include "psram_allocator.h"
#include "main.h"

class NimBLEAdvertisedDevice;

struct MacAddress {
    std::array<uint8_t, 6> bytes;
    
    MacAddress() { bytes.fill(0); }
    explicit MacAddress(const uint8_t* mac) {
        memcpy(bytes.data(), mac, 6);
    }
};

struct ProbeRequestEvent {
    uint32_t ms;             // when it was received
    uint8_t mac[6];
    int8_t rssi;
    uint8_t channel;
    uint8_t heardOn;         // the channel that was listened to; channel is the one named in the frame
    uint16_t payloadLen;
    uint8_t payload[128];
    bool dstMatch;
    bool isProbeResponse;    // stype 5: addr1=DA (device), addr2=SA (AP), addr3=BSSID
    uint8_t addr1[6];        // destination (the device that sent the probe request)
    uint8_t addr3[6];        // BSSID of the responding AP
};

extern QueueHandle_t probeRequestQueue;

struct BleAdvEvent {
    uint32_t ms;             // when it was received
    uint8_t mac[6];
    int8_t rssi;
    char name[32];
    uint8_t mfrData[8];
    uint8_t mfrDataLen;
    uint8_t payload[64];
    uint8_t payloadLen;
};

extern QueueHandle_t bleAdvQueue;

struct IEOrderSignature {
    uint8_t ieTypes[16];
    uint8_t ieCount;
    uint16_t orderHash;
};

struct BehavioralSignature {
    uint32_t probeIntervals[20];
    uint8_t intervalCount;
    
    int8_t rssiHistory[20];
    uint8_t rssiHistoryCount;
    
    uint32_t channelBitmap;
    uint16_t ieFingerprint[6];
    uint16_t ieFingerprintMinimal[6];
    IEOrderSignature ieOrder;
    IEOrderSignature ieOrderMinimal;
    
    bool hasFullSignature;
    bool hasMinimalSignature;

    float intervalConsistency;
    float rssiConsistency;
    
    uint32_t observationCount;
    uint32_t lastObserved;
    float trackConfidence;
    
    uint8_t burstCount;
    uint32_t burstDuration;
    float burstIntervalMean;
};

struct ProbeSession {
    uint8_t mac[6]{};
    uint32_t startTime{};
    uint32_t lastSeen{};

    uint32_t probeTimestamps[50]{};
    uint8_t probeCount{};

    int16_t rssiSum{};
    int8_t rssiMin{};
    int8_t rssiMax{};
    std::vector<int8_t, CacheAllocator<int8_t>> rssiReadings{};

    uint8_t primaryChannel{};
    uint32_t channelMask{};
    uint16_t fingerprint[6]{};
    IEOrderSignature ieOrder{};

    uint16_t lastSeqNum{};
    bool seqNumValid{};
    uint16_t seqNumGaps{};
    uint16_t seqNumWraps{};

    float avgProbeInterval{};
    float intervalStdDev{};
    float rssiVariance{};

    bool linkedToIdentity{};
    char linkedIdentityId[10]{};

    bool hasGlobalMacLeak{};
    uint8_t globalMacLeaked[6]{};

    char deviceName[32]{};
    char probedSSID[33]{};
    uint8_t mfrData[8]{};
    uint8_t mfrDataLen{};
};

struct DeviceIdentity {
    char identityId[10]{};
    std::vector<MacAddress, CacheAllocator<MacAddress>> macs{};
    BehavioralSignature signature{};
    uint32_t firstSeen{};
    uint32_t lastSeen{};
    float confidence{};
    uint8_t sessionCount{};
    uint8_t observedSessions{};

    uint16_t lastSequenceNum{};
    bool sequenceValid{};

    bool hasKnownGlobalMac{};
    uint8_t knownGlobalMac[6]{};

    bool isBLE{};
    char deviceName[32]{};
    char probedSSID[33]{};
    int8_t rssiAvg{};
    int8_t rssiMin{};
    int8_t rssiMax{};
    uint8_t primaryChannel{};
    uint32_t probeCount{};
    uint8_t mfrData[8]{};
    uint8_t mfrDataLen{};

    // The linker's device this identity stands for, 0 until one of its addresses is heard. Not saved.
    uint32_t device{};
    idreport::Report report{};
};

const uint32_t SESSION_START_THRESHOLD = 3000;
const uint32_t SESSION_END_TIMEOUT = 10000;
const uint32_t SESSION_CLEANUP_AGE = 45000;
const uint32_t TRACK_STALE_TIME = 86400000; // 24hr window for SD 
const uint32_t RAND_IDENTITY_SAVE_MS = 300000;
#define RAND_IDENTITIES_FILE "/rand_identities.dat"
#define RAND_IDENTITIES_TMP "/rand_identities.dat.tmp"
#define RAND_IDENTITIES_BAK "/rand_identities.dat.bak"
const uint32_t MAX_LINKED_MACS_PER_IDENTITY = 128;
const uint32_t FINGERPRINT_MATCH_THRESHOLD = 2;

struct AuthFrameEvent {
    uint8_t mac[6];
    int8_t rssi;
    uint8_t channel;
#ifdef ARDUINO_XIAO_ESP32C5
    uint8_t payload[32];
#else
    uint8_t payload[256];
#endif
    uint16_t len;
};

using ActiveSessionsMap = std::map<String, ProbeSession, std::less<String>,
    CacheAllocator<std::pair<const String, ProbeSession>>>;
using DeviceIdentitiesMap = std::map<String, DeviceIdentity, std::less<String>,
    CacheAllocator<std::pair<const String, DeviceIdentity>>>;
using IdentityMerges = std::vector<idreport::Merge, PsramAllocator<idreport::Merge>>;

extern std::atomic<bool> randomizationDetectionEnabled;
extern ActiveSessionsMap activeSessions;
extern DeviceIdentitiesMap deviceIdentities;
extern uint32_t identityIdCounter;
extern std::mutex randMutex;
extern QueueHandle_t authFrameQueue;

void randomizationDetectionTask(void *pv);
void processProbeRequest(const uint8_t *mac, int8_t rssi, uint8_t channel, uint8_t heardOn,
                        const uint8_t *payload, uint16_t length);
void resetRandomizationDetection();
void correlateAuthFrameToRandomizedSession(const uint8_t* globalMac, int8_t rssi, 
                                           uint8_t channel, const uint8_t* frame, uint16_t frameLen);
void extractIEFingerprint(const uint8_t *ieData, uint16_t ieLength, uint16_t fingerprint[6]);
void extractIEOrderSignature(const uint8_t *ieData, uint16_t ieLength, IEOrderSignature& sig);
void extractBLEFingerprintFromPayload(const uint8_t* payload, uint8_t payloadLen, uint16_t fingerprint[6]);
bool matchFingerprints(const uint16_t fp1[6], const uint16_t fp2[6], uint8_t& matches);
uint16_t computeCRC16(const uint8_t *data, uint16_t length);
uint16_t extractSequenceNumber(const uint8_t *payload, uint16_t length);
bool isMinimalSignature(const uint16_t fingerprint[6]);
float calculateIntervalConsistency(const uint32_t intervals[], uint8_t count);
float calculateRssiConsistency(const int8_t readings[], uint8_t count);
uint32_t countChannels(uint32_t bitmap);
void linkSessionToTrackBehavioral(ProbeSession& session);

bool detectGlobalMACLeak(const ProbeSession& session, uint8_t* globalMac);

void cleanupStaleSessions();
void cleanupStaleTracks();

void saveDeviceIdentities();
bool randArchiveFlushPending();
void loadDeviceIdentities();

String generateTrackId();
void getRandomizationResults(antihunter::ResultsText &out);
bool isRandomizedMAC(const uint8_t *mac);
bool isGlobalMAC(const uint8_t *mac);

