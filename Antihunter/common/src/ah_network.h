// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include "scanner.h"

// T114 v2 rate limiter for Serial Module
// ~400 B/s sustained, 1 KB burst. Consumer task owns inter-frame pacing via vTaskDelayUntil.
class SerialRateLimiter {
private:
    static const uint32_t MAX_TOKENS = 1000;
    static const uint32_t REFILL_INTERVAL = 1000;
    static const uint32_t TOKENS_PER_REFILL = 400;

    portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
    uint32_t tokens;
    unsigned long lastRefill;

public:
    SerialRateLimiter();
    bool canSend(size_t messageLength);
    void consume(size_t messageLength);
    void refillTokens();
    void flush();
    uint32_t available() { portENTER_CRITICAL(&mux); uint32_t t = tokens; portEXIT_CRITICAL(&mux); return t; }
    static constexpr uint32_t capacity() { return MAX_TOKENS; }
};

// Mesh TX priority classes (Phase 2).
// CONTROL preempts EVENT preempts BULK at drain time, and CONTROL/EVENT may evict back-of-BULK on enqueue-full.
enum MeshPriority : uint8_t {
    PRIO_CONTROL = 0,  // triangulation T_F/T_C/T_D, *_ACK, TRI_*, TRIANGULATE_*
    PRIO_EVENT   = 1,  // ATTACK, DEAUTH, DETECT, EAPOL, HSHK, KARMA, VIBRATION, GPS, RTC_SYNC, STARTUP, Target
    PRIO_BULK    = 2,  // DEVICE, SCAN_DONE, heartbeat, default
    PRIO_IDLE    = 3,
    PRIO_DEFAULT = PRIO_BULK,
};

bool sendToSerial1(const String &message, bool canDelay = true);
bool meshWriteLines(const String &message, bool canDelay);
void meshSetEnabled(bool on);
bool meshEnqueue(const String &msg, bool priority = false);
bool meshEnqueuePrio(const String &msg, MeshPriority prio);
bool meshEnqueueDone(const String &msg, bool bulk = false);
void meshTxFlushQueue(bool includeControl = false);
uint32_t meshTxQueueDepth();
uint32_t meshBulkWaiting();
bool meshTxPending();
uint32_t meshMsgUnits(const String &msg);
enum ScanMode { SCAN_WIFI, SCAN_BLE, SCAN_BOTH };

#ifndef AP_CHANNEL
#define AP_CHANNEL 6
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

// Network and Web Server functions
void initializeNetwork();
void initializeMesh();

// Mesh communication
bool sendMeshNotification(const Hit &hit);
void sendMeshCommand(const String &command);
void processMeshMessage(const String &message, bool fromRadio = true, bool radioPrefixed = false);
void meshSplitSender(const String &line, String &sender, String &payload, bool radioPrefixed = false);
String meshRowName(const String &name);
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
int schedFire(const String &path, const String &body);
String schedCommand(const String &path, const String &body);
bool spawnSecureErase(const String &reason);
String meshExpandCommand(const String &cmd);
void setNodeId(const String &id);
String getNodeId();
extern unsigned long meshSendInterval;

struct MeshFleetEntry {
    String   label;
    String   type;
    String   mode;
    String   scan;
    String   lastMsg;
    bool     isNode  = false;
    bool     ctrl    = false;
    bool     hasPos  = false;
    float    temperature = 0.0f;
    float    hdop    = 0.0f;
    double   lat     = 0.0;
    double   lon     = 0.0;
    uint32_t hits    = 0;
    uint32_t alarms  = 0;
    uint32_t uptime  = 0;
    uint32_t msgs    = 0;
    uint32_t firstHeard = 0;
    uint32_t lastHeard  = 0;
    uint32_t lastDirect = 0;
};
