// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "scanner.h"
#include "ah_network.h"
#include "main.h"
#include <RTClib.h>
#include <TinyGPSPlus.h>
#include <FS.h>
#include <SD.h>
#include <mutex>

#ifndef COUNTRY
#define COUNTRY "US"
#endif
#ifdef ARDUINO_XIAO_ESP32C5
#ifndef MESH_RX_PIN
#define MESH_RX_PIN 7    // D3
#endif
#ifndef MESH_TX_PIN
#define MESH_TX_PIN 23   // D4
#endif
#ifndef VIBRATION_PIN
#define VIBRATION_PIN 0  // D1
#endif
#define SD_CS_PIN   1    // D0
#define SD_CLK_PIN  8    // D8
#define SD_MISO_PIN 9    // D9
#define SD_MOSI_PIN 10   // D10
#define GPS_RX_PIN 12    // D7
#define GPS_TX_PIN 11    // D6
#define RTC_SDA_PIN 25   // D2
#define RTC_SCL_PIN 24   // D5
#else
#ifndef MESH_RX_PIN
#define MESH_RX_PIN 4    // TO MESH PIN 9/19 T114/V3
#endif
#ifndef MESH_TX_PIN
#define MESH_TX_PIN 5    // TO MESH PIN 10/20 T114/V3
#endif
#ifndef VIBRATION_PIN
#define VIBRATION_PIN 2  // TO SW-420 D0
#endif

// SD Card (SPI)
#define SD_CS_PIN   1    // CS on D0
#define SD_CLK_PIN  7    // CLK on D8
#define SD_MISO_PIN 8    // MISO on D9
#define SD_MOSI_PIN 9    // MOSI on D10

// GPS (UART)
#define GPS_RX_PIN 44   // GPS RX
#define GPS_TX_PIN 43   // GPS TX

// RTC (I2C)
#define RTC_SDA_PIN 3    // RTC SDA
#define RTC_SCL_PIN 6    // RTC SCL
#endif

#ifndef SD_SPI_HZ
#define SD_SPI_HZ          25000000
#endif
#define SD_SPI_HZ_SAFE     4000000
#define SD_SPI_HZ_FALLBACK 400000

// Configuration constants
#define CONFIG_FILE "/config.json"
#define CONFIG_TMP_FILE "/config.json.tmp"
#define CONFIG_BAK_FILE "/config.json.bak"
#define CONFIG_BAD_FILE "/config.json.bad"
#define MAX_CONFIG_SIZE 4096

#include "sd_store.h"

String jsonEscape(const String &in);

// RTC Status
extern RTC_DS3231 rtc;
extern bool rtcAvailable;
extern bool rtcSynced;
extern time_t lastRTCSync;
extern SharedText rtcTimeString;
extern SemaphoreHandle_t rtcMutex;

bool waitForInitialConfig();
void initializeRTC();
void syncRTCFromGPS();
bool gpsDateMatchesTime();
void updateRTCTime();
String getFormattedTimestamp();
String formatEpochLocalOrUTC(time_t epoch);
time_t getRTCEpoch();
uint32_t getEventTimestamp();
bool setRTCTimeFromEpoch(time_t epoch);
void updateLocalTZFromGPS();
time_t nodeLocalToEpoch(int year, int month, int day, int hour, int minute);
time_t nodeLocalAddDays(time_t epoch, int days);
String nodeLocalString(time_t epoch);
String nodeTZAbbrev(time_t epoch);

// Sensors and GPS
extern bool sdAvailable;
extern bool sdAutoRepair;
bool sdMountOrRepair();
void setSdAutoRepair(bool on);
void loadSdAutoRepair();
bool sdRepairNow(const char *from);
extern std::atomic<bool> gpsValid;
extern float gpsLat, gpsLon;
extern SemaphoreHandle_t gpsMutex;
inline void gpsSnap(float &lat, float &lon) {
    if (!gpsMutex) { lat = gpsLat; lon = gpsLon; return; }
    xSemaphoreTake(gpsMutex, portMAX_DELAY);
    lat = gpsLat; lon = gpsLon;
    xSemaphoreGive(gpsMutex);
}
extern SharedText lastGPSData;
extern HardwareSerial GPS;
extern TinyGPSPlus gps;
extern volatile bool vibrationDetected;
extern unsigned long lastVibrationTime;
extern unsigned long lastVibrationAlert;
extern bool vibAutoScanEnabled;
extern uint8_t vibAutoScanMode;
extern uint16_t vibAutoScanDuration;
extern uint32_t vibAutoScanCooldownMs;
extern bool vibAutoScanPreempt;
extern volatile bool vibAutoScanPending;
extern unsigned long lastVibAutoScanFire;

void initializeHardware();
void initializeVibrationSensor();
void initializeSD();
void initializeGPS();

void updateSetupModeStatus();
void checkAndSendVibrationAlert();
void updateGPSLocation();
bool gpsManualValid(double lat, double lon);
void gpsManualLoad();
bool gpsManualSet(double lat, double lon);
void gpsManualClear();
bool gpsManualGet(float &lat, float &lon);
bool gpsLiveFix();
bool gpsUsingManual();
float gpsHdop();
void sendStartupStatus();
void sendGPSLockStatus(bool locked);
void parseChannelsCSV(const String &csv);
bool saveTargetsList(const String &txt);
String prefsGetString(const char *key, const String &defaultValue);
float prefsGetFloat(const char *key, float defaultValue);
extern unsigned long lastSaveTime;
void saveConfiguration();
void serviceDeferredSave();
void loadConfiguration();
void syncSettingsToNVS();
void logToSD(const String &data);
void logToSDClose();
void sdRegisterRestartSave();
void sdDisableRestartSave();
void logEventToSD(const char* path, const String& jsonLine);
void logEventsToSD(const char* path, const String* lines, size_t count);

#define RESULTS_SNAPSHOT_FILE "/last_results.txt"
#define RESULTS_SNAPSHOT_TMP "/last_results.tmp"
#define RESULTS_SNAPSHOT_BAK "/last_results.bak"
#define RESULTS_SNAPSHOT_INTERVAL_MS 60000
#define RESULTS_SNAPSHOT_MAX_BYTES 16384

void recordBootReason();
void logBootRecord();
void markUptimeAlive();
const char *getResetReasonText();
bool wasCleanBoot();
void saveResultsSnapshot(bool force = false);
void loadResultsSnapshot();

// Tamper Detection System
extern bool tamperEraseActive;
extern uint32_t tamperSequenceStart;
extern bool autoEraseEnabled;
extern uint32_t autoEraseDelay;
extern uint32_t autoEraseCooldown;
extern uint32_t vibrationsRequired;
extern uint32_t detectionWindow;
extern uint32_t setupDelay;
extern uint32_t setupStartTime;
extern bool inSetupMode;
extern SharedText eraseStatus;
extern bool eraseInProgress;

// Battery Saver Mode
extern bool batterySaverEnabled;
extern uint32_t batterySaverHeartbeatInterval;
extern uint32_t lastBatterySaverHeartbeat;

bool initiateTamperErase();
void cancelTamperErase();
bool checkTamperTimeout();
bool performSecureWipe();
bool performConfigReset();
bool performDataReset();
void deleteAllFiles(const String &dirname, bool keepConfig = false);
bool executeSecureErase(const String &reason);
String generateEraseToken();
constexpr size_t ERASE_KEY_CHARS = 16;
extern uint8_t g_bootEntropy[ERASE_KEY_CHARS];
void ensureErasePSK();
String computeEraseHmac(const String &nonce);
bool validateEraseResponse(const String &response);
bool validateEraseKeyChange(const String &response);
void setErasePSK(const String &key);
bool erasePskUserSet();
bool erasePskGenerated();
bool erasePskValid(const String &key);
String erasePskCopy();
String issueEraseToken();

// Battery Saver Functions
void enterBatterySaver(uint32_t heartbeatIntervalMs = 300000);
void exitBatterySaver();
void sendBatterySaverHeartbeat();
String getBatterySaverStatus();

