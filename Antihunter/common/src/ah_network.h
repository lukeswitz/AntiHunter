#pragma once
#include <Arduino.h>
#include <WiFi.h>
#if AH_WEB_UI
#include <ESPAsyncWebServer.h>
#endif
#include <Preferences.h>
#include "scanner.h"

// T114 v2 rate limiter for Serial Module
// Rebalanced (Phase 4): ~167 B/s sustained, 1 KB burst. Consumer task owns inter-frame pacing via vTaskDelayUntil.
class SerialRateLimiter {
private:
    static const uint32_t MAX_TOKENS = 1000;
    static const uint32_t REFILL_INTERVAL = 1000;
    static const uint32_t TOKENS_PER_REFILL = 400;

    uint32_t tokens;
    unsigned long lastRefill;

public:
    SerialRateLimiter();
    bool canSend(size_t messageLength);
    void consume(size_t messageLength);
    void refillTokens();
    void flush();
    uint32_t available() const { return tokens; }
    static constexpr uint32_t capacity() { return MAX_TOKENS; }
};

// Mesh TX priority classes (Phase 2). CTRL preempts EVENT preempts BULK; CTRL/EVENT may evict back-of-BULK on enqueue-full.
enum MeshPriority : uint8_t {
    PRIO_CONTROL = 0,
    PRIO_EVENT   = 1,
    PRIO_BULK    = 2,
    PRIO_DEFAULT = PRIO_BULK,
};

bool sendToSerial1(const String &message, bool canDelay = true);
bool meshEnqueue(const String &msg, bool priority = false);
bool meshEnqueuePrio(const String &msg, MeshPriority prio);
void meshTxFlushQueue(bool includeControl = false);
uint32_t meshTxQueueDepth();
bool meshTxPending();
uint32_t meshMsgUnits(const String &msg);
enum ScanMode { SCAN_WIFI, SCAN_BLE, SCAN_BOTH };

#ifndef AP_CHANNEL
#define AP_CHANNEL 6
#endif
#if AH_WEB_UI
#ifndef AP_SSID
#define AP_SSID "Antihunter"
#endif
#ifndef AP_PASS
#define AP_PASS "antihunt3r123"
#endif
#ifndef AP_INACTIVE_TIME_SEC
#define AP_INACTIVE_TIME_SEC 3600
#endif
#ifndef AP_JOIN_HOLD_MS
#define AP_JOIN_HOLD_MS 4000
#endif
#ifndef AP_HOME_DWELL_MS
#define AP_HOME_DWELL_MS 150
#endif
#ifndef AP_BLE_SCAN_WINDOW_MS
#define AP_BLE_SCAN_WINDOW_MS 30
#endif
#endif
#ifdef ARDUINO_XIAO_ESP32C5
#define DEFAULT_CHANNELS {1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165}
#define DEVICE_DUAL_BAND 1
#define DEFAULT_BAND_MODE 2
#define AH_CHIP_TAG "C5 "
#else
#define DEFAULT_CHANNELS {1,2,3,4,5,6,7,8,9,10,11}
#define DEVICE_DUAL_BAND 0
#define DEFAULT_BAND_MODE 0
#define AH_CHIP_TAG ""
#endif

constexpr int MAX_MESH_SIZE = 230;  // packs more DEVICE rows/frame; stays under Meshtastic 237B text-payload cap
constexpr size_t MESH_RADIO_PACKET_BYTES = 233;
constexpr uint32_t MESH_RADIO_READ_IDLE_MS = 1500;
extern SerialRateLimiter rateLimiter;
extern SemaphoreHandle_t serial1Mutex;
extern std::atomic<bool> g_eraseWipeBusy;
extern bool meshEnabled;
extern bool hbEnabled;
extern uint32_t hbInterval;
extern bool vibrationEnabled;

// Mesh communication
void initializeNetwork();
void initializeMesh();
bool sendMeshNotification(const Hit &hit);
void sendMeshCommand(const String &command);
void processMeshMessage(const String &message, bool fromRadio = true);
void meshSplitSender(const String &line, String &sender, String &payload);
String meshRedactSecrets(const String &line);
void meshFleetObserve(const String &sender, const String &payload, bool direct);
void fleetRelayInit();
void fleetRelayTick();
bool fleetUnwrapReply(String &sender, String &payload);
void fleetObserveReply(const String &sender, const String &payload, bool viaRelay);
void fleetNoteSent(const String &target, const String &cmd);
String fleetCmdsJson();
void fleetDevHeard(const String &line);
void fleetDevForEach(void (*emit)(const char *line, void *ctx), void *ctx);
String meshFleetJson();
int fleetSend(String node, String cmd, String &msg);
void processUSBToMesh();
void usbRecoverRx();
void serviceVibrationAutoScan();
bool vibAutoScanWaiting();
void scheduleTick();
bool schedulerYieldRadio(const char *who);
int schedAddBlock(const String &at, long period, const String &path, const String &body, String &msg);
bool schedDelIndex(int want);
String schedListText();
time_t schedNow();
bool spawnSecureErase(const String &reason);
String meshExpandCommand(const String &cmd);
void setNodeId(const String &id);
String getNodeId();
extern unsigned long meshSendInterval;

#if AH_WEB_UI
extern AsyncWebServer *server;
extern volatile uint32_t apScanSuppressUntilMs;
extern volatile bool apReachDuringScan;
void apJoinNoteFrame(const uint8_t *frame, uint16_t len);
bool apJoinHoldActive();
bool apJoinHoldEnter(const char *who);
void startSoftApAndWeb();
void startWebServer();
void webAuthApply();
int schedPost(const String &path, const String &body);
void schedSetClock(int64_t epoch);
bool schedDelLine(const String &del);
uint32_t meshTxDroppedCount();
void fleetDevClear();
String fleetRepliesJson();
void meshFleetClear();
#endif
