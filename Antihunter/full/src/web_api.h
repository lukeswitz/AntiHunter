// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include "ah_json.h"
#include <ESPAsyncWebServer.h>
#include <time.h>
#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include "psram_allocator.h"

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
#ifndef AP_BLE_SCAN_INTERVAL_MS
#define AP_BLE_SCAN_INTERVAL_MS 83
#endif
#ifndef AP_BLE_SCAN_WINDOW_MS
#define AP_BLE_SCAN_WINDOW_MS 33
#endif
#ifndef AP_BLE_PART_MS
#define AP_BLE_PART_MS 330
#endif
#ifndef AP_BLE_PARTS_PER_LONG_RANGE
#define AP_BLE_PARTS_PER_LONG_RANGE 8
#endif

extern AsyncWebServer *server;
extern volatile uint32_t apScanSuppressUntilMs;
extern volatile bool apReachDuringScan;
void apJoinNoteFrame(const uint8_t *frame, uint16_t len);
bool apJoinHoldActive();
bool apJoinHoldEnter(const char *who);
bool apStaysJoinable();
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
void fleetRepliesInit();
void fleetReplyRecord(const String &sender, const String &payload, uint32_t now);
void selftestHttpCheck();
void selftestHttpCommand(const String &command);
void selftestDevDbStream(const String &command);
void selftestProbeDbStream(const String &command);

String getRTCTimeString();
const char *nodeTZPosix();
long nodeTZOffset(time_t epoch);
extern volatile bool sdRepairPending;
void serviceSdRepair();
String getDiagnostics();
String getGPSData();
uint32_t getPrevBootUptimeSec();
bool prevBootUptimeKnown();
bool resultsWereRestored();
bool webPassValid(const String &pass);
String webPassEffective();
void setWebPass(const String &pass);
void setWebAuthEnabled(bool on);
bool webPassCheck(const String &pass);
void loadWebConfig(JsonDocument &doc);
void applyWebSecrets(JsonDocument &doc);

void randomizeMacAddress();
void webSetSelfApIdentity(const uint8_t selfMac[6]);
void webBootBanner();

void requestTriangulationStop();
String calibrationJson();

String getPcapStatusJson();
String getPcapListJson();
uint32_t pcapDeleteAll();

void   tof_ping(const char *targetNode);
void   tof_broadcastPing();
String tof_getPeersJson();
void   tof_clear();
String tsf_getSkewJson();
void   tsf_clear();
void   karma_setEnabled(bool on);
bool   karma_isEnabled();
String karma_getJson();
void   karma_clear();
String pwnagotchi_getJson();
void   pwnagotchi_clear();
String attacker_getActiveHuntsJson();
void   attacker_clearHunts();
void   attacker_setCooldown(uint32_t ms);
String hshk_getReconJson();
void   hshk_clear();
uint32_t hshk_krackEvents();
String pg_getGraphJson();
void pg_clear();
void detect_onSoftApDisconnect(const uint8_t *clientMac, uint8_t reasonCode);
void detect_onSoftApConnect(const uint8_t *clientMac);
void detect_onSoftApProbeReq(const uint8_t *srcMac, int8_t rssi);
String detect_getApClientsJson();
void detect_setVerbose(bool on);
void quorum_setRequired(const String &type, uint8_t n);
String detect_getQuorumStatusJson();
String detect_getRidClaimsJson();
String detect_getBloomStatsJson();
String detect_getReconJson();
void detect_clearRecon();
String meshradio_getJson();
void meshradio_clear();
String detect_getHealthJson();
bool ppsLocked();
uint32_t ppsLastEdgeMicros();
String detect_getPmkidJsonl();
String detect_getEvilTwinJsonl();
String detect_getSsidConfusionJsonl();
String detect_getSaeDosJsonl();
String detect_getOweAbuseJsonl();
String detect_getFragAttackJsonl();
String detect_getBleMalformedJsonl();
void detect_clearSession();
String detect_getSessionJson();
void detect_sessionMarksReset();
namespace ah_detect {
void tof_ping(const char *targetNode);
void tof_broadcastPing();
void fleetUpNote(const String &node, bool startup, uint32_t now);
void fleetApWantAnswer(const String &node);
void fleetApStart();
void fleetApPump(uint32_t now);
}

bool scanStopping();
void hopScanAbort();
void apServiceNow();
bool apHopHold();
bool apHopScan(size_t &idx, bool apHasSta, bool triPin);
void radioApplyHomeDwell();
uint32_t meshDedupCount();
String getTargetsList();
String getSnifferCache();
String getAllowlistText();

using PsramJsonString = std::basic_string<char, std::char_traits<char>, PsramAllocator<char>>;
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
    std::shared_ptr<uint8_t> keep;
    ~ProbeDBStream();
    uint16_t pendLen = 0;
    uint16_t pendOff = 0;
    char pend[768] = {};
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

// SD device database (every device seen by any scan)
constexpr size_t DB_STREAM_WAIT = SIZE_MAX;
bool dbWorkerKick();
bool sdWorkerRun(std::function<void()> job);
void deviceListCatalogStart();
int32_t dbWorkerStackFree();
bool sdQuickRun(std::function<void()> job);
int32_t sdQuickStackFree();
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
    std::shared_ptr<uint8_t> keep;
    ~DeviceDBStream();
    uint16_t pendLen = 0;
    uint16_t pendOff = 0;
    char pend[320] = {};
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
