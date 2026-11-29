#pragma once
#include "drone_detector.h"
#include <Arduino.h>
#include <vector>
#include <set>
#include <map>
#include <string>
#include <atomic>
#include <functional>
#include <memory>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/idf_additions.h"
#include "randomization.h"
#include "psram_allocator.h"
#include "psram_table.h"

#ifdef CONFIG_FREERTOS_UNICORE
#define SCAN_CORE 0
#else
#define SCAN_CORE 1
#endif

#define AH_ISR_QUEUE_CAPS AH_ALLOC_CAPS
#define AH_PROBE_QUEUE_LEN 2048
#define AH_MAC_QUEUE_LEN 2048

// Dual/5GHz has 9+ channels; cap the per-channel WiFi interval so a full sweep is ~seconds.
#ifndef AH_WIFI_5G_INTERVAL_MS
#define AH_WIFI_5G_INTERVAL_MS 800
#endif

static inline BaseType_t ahCreateTask(TaskFunction_t fn, const char *name, uint32_t stack,
                                       void *arg, UBaseType_t prio, TaskHandle_t *handle,
                                       BaseType_t core, bool psramStack = false) {
#ifdef CONFIG_FREERTOS_UNICORE
    core = 0;
#endif
#ifdef ARDUINO_XIAO_ESP32C5
    BaseType_t rc = psramStack
        ? xTaskCreatePinnedToCoreWithCaps(fn, name, stack, arg, prio, handle, core, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)
        : xTaskCreatePinnedToCore(fn, name, stack, arg, prio, handle, core);
#else
    (void)psramStack;
    BaseType_t rc = xTaskCreatePinnedToCore(fn, name, stack, arg, prio, handle, core);
#endif
    if (rc != pdPASS) {
        Serial.printf("[TASK] create %s failed: stack=%u free-int=%u largest-int-block=%u\n",
                      name, (unsigned)stack,
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    }
    return rc;
}

struct Hit {
   uint8_t mac[6] = {0};
   int8_t rssi = 0;
   uint8_t ch = 0;
   char name[32] = {0};
   bool isBLE = false;
   bool isApple = false;
   char cls[24] = {0};
   uint8_t auth = 0xFF;
};

using UniqueMacsSet = PsramTable<uint8_t>;
using DeviceLastSeenMap = std::map<String, uint32_t, std::less<String>,
    PsramAllocator<std::pair<const String, uint32_t>>>;
using HitsVecPsram = std::vector<Hit, PsramAllocator<Hit>>;
// NimBLE treats 0xFF as no limit on devices stored per scan window.
constexpr uint8_t BLE_SCAN_RESULTS_UNLIMITED = 0xFF;
using PsramJsonString = std::basic_string<char, std::char_traits<char>, PsramAllocator<char>>;

struct Target {
    uint8_t bytes[6];
    uint8_t len;
    char identityId[10];
    char ssid[33];
};

struct Allowlist {
    uint8_t bytes[6];
    uint8_t len;
};

struct ProbeDevice {
    uint8_t mac[6];
    int8_t rssi;
    int8_t rssiMin;
    int8_t rssiMax;
    uint8_t channel;
    uint32_t firstSeen;
    uint32_t lastSeen;
    uint32_t probeCount;
    uint32_t wildcardCount;
    char ssids[8][33];
    uint8_t ssidCount;
    bool isRandomized;
    bool isTargetHit;
    bool isDstHit;
    bool isBLE;
    char vendor[24];
    char name[32];
    char hitReason[10];
    // Historical intelligence (from SD probe database)
    uint32_t histTotalSeen;       // lifetime probe count across all sessions
    uint32_t histFirstEpoch;      // first-ever epoch (seconds since boot of first session, or RTC)
    uint32_t histLastEpoch;       // last-seen epoch
    uint16_t histSessionCount;    // how many scan sessions this device appeared in
    bool histKnown;               // true if device was in SD database before this scan
    uint32_t dbMergedProbes;      // probeCount already added to the probe database
    bool dbMerged;                // this sighting is already counted as a session
    // Probe response intelligence (addr3 = BSSID of responding AP)
    char respondingAP[18];        // BSSID of AP that responded to this device's probe
    char respondingSSID[33];      // SSID from probe response
};

// SD-backed probe device database entry (one per known device)
struct ProbeDBEntry {
    char mac[18];
    uint32_t totalSeen;
    uint32_t firstEpoch;
    uint32_t lastEpoch;
    uint16_t sessionCount;
    char ssids[8][33];
    uint8_t ssidCount;
    int8_t bestRssi;
    char vendor[24];
    char name[32];
    bool isRandomized;
    bool isBLE;
    uint8_t channel;
};

struct DeviceDBEntry {
    char mac[18];
    uint32_t totalSeen;
    uint32_t firstEpoch;
    uint32_t lastEpoch;
    uint16_t sessionCount;
    int8_t bestRssi;
    char vendor[24];
    char name[32];
    bool isRandomized;
    bool isBLE;
    uint8_t channel;
};

struct TriangulationAccumulator {
    uint8_t targetMac[6];

    int wifiHitCount;
    int8_t wifiMaxRssi;
    int8_t wifiMinRssi;
    float wifiRssiSum;

    int bleHitCount;
    int8_t bleMaxRssi;
    int8_t bleMinRssi;
    float bleRssiSum;

    float lat;
    float lon;
    float hdop;
    uint16_t gpsSamples;
    float bestHdop;
    uint8_t gpsRejects;
    bool hasGPS;

    uint32_t lastSendTime;
    uint32_t lastSendSeq;
};

struct DeauthHit {
   uint8_t srcMac[6];
   uint8_t destMac[6];
   uint8_t bssid[6];
   int8_t rssi;
   uint8_t channel;
   uint16_t reasonCode;
   uint32_t timestamp;
   bool isDisassoc;
   bool isBroadcast;
   uint16_t companyId;
   uint16_t seqCtrl;       // raw bytes 22-23 — forge fingerprint fixed 0xF0FF
   uint8_t toolHint;       // bit0=tool(seq=0xF0FF + reason 2)
                           // bit1=tool(reason in {1,4,6,7,8} + randomized seq)
                           // bit2=tool burst flood (broadcast dst)
};

struct RFScanConfig {
    uint32_t wifiChannelTime{};
    uint32_t wifiScanInterval{};
    uint32_t bleScanInterval{};
    uint32_t bleScanDuration{};
    uint8_t preset{};
    String wifiChannels;
    int8_t globalRssiThreshold{};
    uint8_t bandMode{};  // 0=2.4GHz, 1=5GHz, 2=both
};

// Granular settings
extern RFScanConfig rfConfig;
void memMark(const char *what);
void setRFPreset(uint8_t preset);
void setCustomRFConfig(uint32_t wifiChanTime, uint32_t wifiInterval, uint32_t bleInterval, uint32_t bleDuration, const String &channels, int8_t rssiThreshold);
void loadRFConfigFromPrefs();
void setGlobalRssiThreshold(int8_t threshold);
void setBandMode(uint8_t mode);
void rebuildActiveChannels();
extern std::atomic<bool> g_dronePinChannel;
extern std::atomic<bool> g_channelsAmended;
void applyBandMode();
uint8_t nextActiveScanChannel();
#ifndef AH_SCAN_ACTIVE_MIN_MS
#define AH_SCAN_ACTIVE_MIN_MS 40
#endif
#ifndef AH_SCAN_ACTIVE_MIN_DEFAULT_MS
#define AH_SCAN_ACTIVE_MIN_DEFAULT_MS 100
#endif
#ifndef AH_SCAN_TIMEOUT_MS
#define AH_SCAN_TIMEOUT_MS 8000
#endif
extern std::atomic<bool> g_dronePinChannel;

#ifndef AH_AP_BEACON_TIMEOUT_MS
#define AH_AP_BEACON_TIMEOUT_MS 6000
#endif
#ifndef AH_AP_SERVICE_MAX_MS
#define AH_AP_SERVICE_MAX_MS 1500
#endif
#ifndef AH_AP_SERVICE_WARN_MS
#define AH_AP_SERVICE_WARN_MS 2000
#endif
#ifndef AH_SCAN_ACTIVE_MIN_MS
#define AH_SCAN_ACTIVE_MIN_MS 40
#endif
#ifndef AH_SCAN_ACTIVE_MIN_DEFAULT_MS
#define AH_SCAN_ACTIVE_MIN_DEFAULT_MS 100
#endif
#ifndef AH_SCAN_TIMEOUT_MS
#define AH_SCAN_TIMEOUT_MS 8000
#endif
#ifndef AH_SWEEP_TIMEOUT_MS
#define AH_SWEEP_TIMEOUT_MS 20000
#endif

uint8_t apHomeChannel();
bool apHasClients();
uint32_t apServiceGapMs();
void apMarkServed();
void apServiceNow(const char *why);

extern TaskHandle_t workerTaskHandle;
extern TaskHandle_t blueTeamTaskHandle;
extern std::atomic<bool> scanStopPending;
bool scanBusy();
bool scanStopping();
void stopAllScans(bool cancelMeshDrain = true);
extern std::atomic<bool> meshTxDraining;
extern std::atomic<uint32_t> meshDrainSent;
extern std::atomic<uint32_t> meshDrainTotal;
extern std::atomic<bool> stopMeshDrain;
extern std::atomic<uint32_t> meshTxDroppedRateLimit;
extern std::atomic<uint32_t> meshTxDroppedBufFull;
extern std::atomic<uint32_t> meshTxDroppedTriGate;
void initBLEOnce();
void radioReleaseBLE();
bool sentinelBleTick(bool want);

bool meshShouldSendMac(const String& mac);
void meshMarkMacSent(const String& mac);
void meshDedupClear();
uint32_t meshDedupCount();
void setMeshDedupTtlSec(uint32_t sec);
uint32_t getMeshDedupTtlSec();
void setMeshSessionDedup(bool on);
bool getMeshSessionDedup();
extern const uint32_t MESH_DEDUP_TTL_MIN_S;
extern const uint32_t MESH_DEDUP_TTL_MAX_S;
extern const uint32_t MESH_DEDUP_TTL_DEFAULT_S;

// Allowlist
extern std::vector<Allowlist> allowlist;

extern std::vector<String> ssidTargets;
extern std::atomic<bool> probeDetectionEnabled;
extern std::atomic<bool> probeBroadcastAll;
void releaseProbeQueue();
void releaseAuthFrameQueue();
bool matchesSsid(const char *ssid);
const char* lookupOuiVendor(const uint8_t *mac);
void probeDetectionTask(void *pv);
String getProbeResults();

// SD probe database
void loadProbeDB();
void saveProbeDB(bool releaseCache = false);
bool probeDBFlushPending();
void mergeProbeDeviceToDB(ProbeDevice &dev);
bool lookupProbeHistory(const char *macStr, ProbeDBEntry &out);
uint32_t getProbeDBSize();
// Streams /api/probedb one row at a time, resuming after the last MAC sent.
struct ProbeDBStream {
    uint32_t waitGen = 0;
    uint8_t phase = 0;
    bool first = true;
    bool holds = false;
    size_t cursor = 0;
    size_t end = 0;
    uint8_t *blk = nullptr;
    size_t blkStart = 0;
    size_t blkLen = 0;
    ~ProbeDBStream();
    uint16_t pendLen = 0;
    uint16_t pendOff = 0;
    char pend[768];
};
size_t probeDBStreamFill(ProbeDBStream &st, uint8_t *buf, size_t maxLen);
void probeDBStreamPrepare(ProbeDBStream &st);
struct ProbeLogStream {
    bool started = false;
    size_t end = 0;
    size_t offset = 0;
    bool eof = false;
    size_t pendOff = 0;
    PsramJsonString carry;
    PsramJsonString pend;
};
size_t probeEventsStreamFill(ProbeLogStream &st, uint8_t *buf, size_t maxLen);
bool clearProbeDB();

// SD device database (every device seen by any scan)
void loadDeviceDB();
void saveDeviceDB();
bool deviceDBFlushPending();
void snifferCheckpointToDB();
void deviceDBRestore(const uint8_t *macs, size_t n);
void mergeHitToDeviceDB(const Hit &h, bool newSession = true);
void deviceDBIdleSweep();
uint32_t getDeviceDBSize();
constexpr size_t DB_STREAM_WAIT = SIZE_MAX;
bool dbWorkerKick();
bool sdWorkerRun(std::function<void()> job);
void deviceDBServicePrep();
void probeDBServicePrep();
struct DeviceDBStream {
    uint32_t waitGen = 0;
    size_t cursor = 0;
    size_t end = 0;
    uint8_t phase = 0;
    uint8_t first = 1;
    bool holds = false;
    uint8_t *blk = nullptr;
    size_t blkStart = 0;
    size_t blkLen = 0;
    ~DeviceDBStream();
    uint16_t pendLen = 0;
    uint16_t pendOff = 0;
    char pend[320];
};
size_t deviceDBStreamFill(DeviceDBStream &st, uint8_t *buf, size_t maxLen);
void deviceDBStreamPrepare(DeviceDBStream &st);
struct DbView {
    uint32_t off = 0;
    uint32_t lim = 50;
    uint8_t sort = 9;
    bool asc = false;
    String q;
    uint32_t rangeFrom = 0;
    uint32_t rangeTo = 0;
    bool fresh = false;
    bool timeline = false;
    double tlFrom = 0;
    double tlTo = 0;
    double listFrom = 0;
    double listTo = 0;
    uint16_t cells = 0;
    uint16_t listLim = 30;
    std::atomic<bool> done{false};
    String out;
    std::function<void()> then;
};
bool deviceDBViewStart(std::shared_ptr<DbView> v);
bool probeDBViewStart(std::shared_ptr<DbView> v);
bool clearDeviceDB();

// Eviction and cleanup
const uint32_t EVICTION_AGE_MS = 30000;            // Clean entries older than 30s
const uint32_t MAX_MAP_SIZE = 500;                 // Max map entries in RAM
const uint32_t MAX_TIMING_SIZE = 100;              // Max RAM timing entries per device

// Blue team scans
static int blueTeamDuration = 300;
static bool blueTeamForever = false;

const uint32_t DEAUTH_TARGETED_WINDOW = 10000;     
const uint32_t DEAUTH_TARGETED_THRESHOLD = 10;   // compile default for ah_detect::g_deauthTargetedThresh (NVS "deauTgt")
const uint32_t DEAUTH_CLEANUP_INTERVAL = 60000;    
const uint32_t DEAUTH_HISTORY_MAX_SIZE = 200;    

template <typename V> using U64MapPsram =
    std::map<uint64_t, V, std::less<uint64_t>, PsramAllocator<std::pair<const uint64_t, V>>>;

struct DeauthSrc {
    uint64_t key;
    uint32_t count;
};

struct DeauthDstAgg {
    uint32_t count;
    uint32_t broadcastCount;
    uint32_t targetedCount;
    uint32_t distinctSrc;
    int8_t lastRssi;
    uint8_t channel;
    uint8_t srcUsed;
    DeauthSrc topSrc[5];
};

// Per-scan deauth totals in fixed PSRAM tables that evict oldest and never throw; overflow counts as untracked.
struct DeauthAgg {
    uint32_t total = 0;
    uint32_t forgeHits = 0;
    uint32_t bcastHits = 0;
    uint32_t untracked = 0;
    PsramTable<DeauthDstAgg> byDst;
    PsramTable<uint32_t> srcUnicast;
    void add(const DeauthHit &h);
    void clear();
};

extern DeauthAgg deauthAgg;
extern std::mutex deauthLogMutex;
extern std::atomic<uint32_t> deauthCount;
extern std::atomic<uint32_t> disassocCount;
extern std::atomic<bool> deauthDetectionEnabled;
extern QueueHandle_t deauthQueue;

// Baseline scan
extern uint32_t baselineRamCacheSize;
extern uint32_t lastScanSecs;
extern bool lastScanForever;
extern uint32_t g_curScanEndMs;
extern bool g_curScanForever;
void scanSetCountdown(int secs, bool forever);

extern std::atomic<bool> triangulationActive;
extern std::atomic<uint8_t> triTargetChannel;
extern std::atomic<uint8_t> triTargetRadio;

// Triangulation
extern TriangulationAccumulator triAccum;
extern std::mutex triAccumMutex;
void triangulationResetAccumulator();
extern std::atomic<bool> droneDetectionEnabled;
extern void processDronePacket(const uint8_t *payload, int length, int8_t rssi);
extern QueueHandle_t macQueue;

struct ApInfoEvent {
    uint8_t bssid[6];
    int8_t rssi;
    uint8_t channel;
    char ssid[33];
    uint8_t auth;
};
extern QueueHandle_t apInfoQueue;
extern std::atomic<bool> apCaptureEnabled;
extern std::atomic<uint32_t> g_apQueueDrops;
extern std::atomic<uint32_t> g_probeQueueDrops;
enum QueueDropId : uint8_t {
    QDROP_DEAUTH, QDROP_BLE_ADV, QDROP_DRONE_FRAME, QDROP_DRONE,
    QDROP_AUTH, QDROP_MAC, QDROP_COUNT
};
extern std::atomic<uint32_t> g_queueDrops[QDROP_COUNT];
inline void queueDropNote(QueueDropId id) { g_queueDrops[id].fetch_add(1, std::memory_order_relaxed); }
void printQueueDrops();
constexpr UBaseType_t AP_INFO_QUEUE_LEN = 2048;

// Functions
extern std::atomic<bool> bleLongRange;
void bleApplyScanPhy();
void initializeScanner();
bool matchesIdentityMac(const char* identityId, const uint8_t* mac);
void rebuildIdentityMacSnapshot();
bool saveTargetsList(const String &txt);
void snifferScanTask(void *pv);
void deviceScanResend(const String &arg);
extern volatile bool g_sweepHopChannels;
void splitChannelsBegin(const String &csv);
void listScanTask(void *pv);
void baselineDetectionTask(void *pv);
void blueTeamTask(void *pv);

// Radio control functions
void radioStartSTA();       // Promiscuous mode for sniffer
void radioStopSTA();
void radioStartListScan();  // Non-promiscuous mode for WiFi.scanNetworks()
void radioStopListScan();
void radioStartBLE();
bool radioStartBLEChecked();

// Safe queue functions (mutex protected)
void initMacQueueMutex();
bool safeMacQueueSend(const Hit* hit, TickType_t timeout);
bool safeMacQueueReceive(Hit* hit, TickType_t timeout);
void safeMacQueueDelete();
bool safeMacQueueCreate(size_t queueSize);

String getTargetsList();
String getDiagnostics();
size_t getTargetCount();
String getSnifferCache();

String getAllowlistText();
void saveAllowlist(const String &txt);
bool isAllowlisted(const uint8_t *mac);

bool ssidIsValid(const char *s, size_t len);
bool ssidLooksRandom(const char *s, size_t len);
