// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "hardware.h"
#include "ah_network.h"
#include "scanner.h"
#include "triangulation.h"
#include "detect.h"
#include "drone_detector.h"
#include "meshcore_link.h"
#include "sd_store.h"
#include <Arduino.h>
#include <atomic>
#include <mutex>
#include <time.h>
#include <Preferences.h>
#include "ah_json.h"
#include <WiFi.h>
#include <SD.h>
#include <TinyGPSPlus.h>
#include "esp_heap_caps.h"

extern Preferences prefs;
extern ScanMode currentScanMode;
extern bool hbEnabled;
extern uint32_t hbInterval;
extern std::atomic<bool> scanning;
extern std::atomic<int> totalHits;
extern std::atomic<uint32_t> framesSeen;
extern std::atomic<uint32_t> bleFramesSeen;
extern UniqueMacsSet uniqueMacs;
extern uint32_t lastScanSecs;
extern bool lastScanForever;
extern uint32_t g_curScanEndMs;
extern bool g_curScanForever;
extern String macFmt6(const uint8_t *m);
extern TaskHandle_t blueTeamTaskHandle;
extern TaskHandle_t workerTaskHandle;
extern std::atomic<bool> triangulationActive;
extern uint32_t g_prevUptimeSec;
extern bool g_prevUptimeKnown;
extern bool g_resultsRestored;
extern void applyNodeTZ();
extern bool eraseConstEq(const String &a, const String &b);
extern int64_t uptimeMs64();

volatile bool sdRepairPending = false;

void serviceSdRepair() {
    if (!sdRepairPending) return;
    sdRepairPending = false;
    sdRepairNow("web UI");
}

void loadWebConfig(JsonDocument &doc) {
    if (ahHas(doc, "apSsid") && doc["apSsid"].is<String>()) {
        String apSsid = doc["apSsid"].as<String>();
        if (apSsid.length() > 0) {
            prefs.putString("apSsid", apSsid);
        }
    }

    if (ahHas(doc, "apPass") && doc["apPass"].is<String>()) {
        String apPass = doc["apPass"].as<String>();
        if (apPass.length() >= 8) {
            prefs.putString("apPass", apPass);
            ensureErasePSK();
        }
    }

    if (ahHas(doc, "apAuth")) {
        prefs.putUChar("apAuth", doc["apAuth"].as<uint8_t>() == 1 ? 1 : 0);
    }

    if (ahHas(doc, "apHidden")) {
        prefs.putBool("apHidden", doc["apHidden"].as<bool>());
    }

    if (ahHas(doc, "apReach")) {
        prefs.putBool("apReach", doc["apReach"].as<bool>());
        apReachDuringScan = doc["apReach"].as<bool>();
    }
}

void applyWebSecrets(JsonDocument &doc) {
    if (ahHas(doc, "webPass")) {
        String webPass = doc["webPass"].as<String>();
        if (webPassValid(webPass)) {
            setWebPass(webPass);
            Serial.println("[CONFIG] Web password set");
        } else {
            Serial.println("[CONFIG] Web password rejected: needs 8-63 chars, no ':'");
        }
        doc.remove("webPass");
    }

    if (ahHas(doc, "webAuth")) {
        setWebAuthEnabled(doc["webAuth"].as<bool>());
        doc.remove("webAuth");
    }

    if (ahHas(doc, "apPass")) {
        String apPass = doc["apPass"].as<String>();
        if (apPass.length() >= 8 && apPass.length() <= 63) {
            prefs.putString("apPass", apPass);
            ensureErasePSK();
            Serial.println("[CONFIG] AP password set");
        } else {
            Serial.println("[CONFIG] AP password rejected: needs 8-63 chars");
        }
        doc.remove("apPass");
    }
}

String getDiagnostics() {
    static std::mutex diagMutex;
    static unsigned long lastDiagTime = 0;
    static unsigned long lastTempTime = 0;
    static String cachedDiag = "";
    static String cachedSDInfo = "";
    static String cachedTempInfo = "";

    std::lock_guard<std::mutex> lock(diagMutex);

    if (millis() - lastDiagTime < 500 && cachedDiag.length() > 0) {
        return cachedDiag;
    }
    lastDiagTime = millis();

    String s;
    s.reserve(1024);

    const bool busy = scanBusy();
    s += "Scanning: " + String(busy ? "yes" : "no") + "\n";
    s += "Stopping: " + String(scanStopping() ? "yes" : "no") + "\n";
    const bool finishing = busy && !g_curScanForever &&
                           (!scanning || (g_curScanEndMs != 0 && (int32_t)(millis() - g_curScanEndMs) >= 0));
    s += "Finishing: " + String(finishing ? "yes" : "no") + "\n";
    if (scanning) {
        if (g_curScanForever) {
            s += "Scan remaining: forever\n";
        } else {
            uint32_t nowMs = millis();
            uint32_t remSec = (g_curScanEndMs > nowMs) ? (g_curScanEndMs - nowMs) / 1000 : 0;
            s += "Scan remaining: " + String(remSec) + "\n";
        }
    }
    s += "Triangulating: " + String((triangulationActive || triangulationInitiator) ? "yes" : "no") + "\n";

    if (workerTaskHandle) {
        const char* taskName = pcTaskGetName(workerTaskHandle);
        s += "Task Type: " + String(taskName) + "\n";
    } else if (blueTeamTaskHandle) {
        const char* taskName = pcTaskGetName(blueTeamTaskHandle);
        s += "Task Type: " + String(taskName) + "\n";
    } else {
        s += "Task Type: none\n";
    }

    String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" :
                     (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";

    uint32_t uptime_total_seconds = millis() / 1000;
    uint32_t uptime_hours = uptime_total_seconds / 3600;
    uint32_t uptime_minutes = (uptime_total_seconds % 3600) / 60;
    uint32_t uptime_seconds = uptime_total_seconds % 60;

    char uptimeBuffer[10];
    snprintf(uptimeBuffer, sizeof(uptimeBuffer), "%02u:%02u:%02u", uptime_hours, uptime_minutes, uptime_seconds);
    s += "Up:" + String(uptimeBuffer) + "\n";
    char boardBuffer[16];
    snprintf(boardBuffer, sizeof(boardBuffer), "%012llx", (unsigned long long)ESP.getEfuseMac());
    s += "Board: " + String(boardBuffer) + "\n";
    s += "Build: " AH_GIT_SHA "\n";
    s += "Last reset: " + String(getResetReasonText()) + "\n";
    s += "Prev uptime: " + (prevBootUptimeKnown() ? String(getPrevBootUptimeSec()) + "s" : String("unknown")) + "\n";
    s += "Results restored: " + String(resultsWereRestored() ? "yes" : "no") + "\n";
    s += "Free int heap: " + String((unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL)) + "\n";
    s += "Min free int heap: " + String((unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL)) + "\n";
    if (workerTaskHandle) {
        s += "Scan stack free: " + String((unsigned)uxTaskGetStackHighWaterMark(workerTaskHandle)) + "\n";
    } else if (blueTeamTaskHandle) {
        s += "Scan stack free: " + String((unsigned)uxTaskGetStackHighWaterMark(blueTeamTaskHandle)) + "\n";
    }
    s += "Scan Mode: " + modeStr + "\n";
    String activeRadio;
    if (busy) activeRadio = modeStr;
    else if (blueTeamTaskHandle) activeRadio = "WiFi";
    else if (sentinel_isRunning()) activeRadio = "WiFi";
    else activeRadio = "Idle";
    s += "Active Radio: " + activeRadio + "\n";
    s += "WiFi Frames: " + String((unsigned)framesSeen) + "\n";
    s += "BLE Frames: " + String((unsigned)bleFramesSeen) + "\n";
    s += "Devices Found: " + String(totalHits) + "\n";
    s += "Current channel: " + String(WiFi.channel()) + "\n";
    s += "AP IP: " + WiFi.softAPIP().toString() + "\n";
    s += "Unique devices: " + String((unsigned)uniqueMacs.inserted()) + "\n";
    s += "Targets Loaded: " + String(getTargetCount()) + "\n";
    s += "Mesh Node ID: " + getNodeId() + "\n";
    s += "Mesh: " + String(meshEnabled ? "Enabled" : "Disabled") + "\n";
    s += "Mesh transport: " + String(g_meshcoreTransport ? "MeshCore" : "Meshtastic") + "\n";
    if (meshEnabled && meshDrainTotal.load() > 0) {
        s += "Mesh TX: draining " + String(meshDrainSent.load()) + "/" + String(meshDrainTotal.load()) + "\n";
    } else {
        s += "Mesh TX: idle\n";
    }
    s += "Mesh TX drops: full=" + String(meshTxDroppedCount()) +
         " rate=" + String(meshTxDroppedRateLimit.load()) +
         " bufFull=" + String(meshTxDroppedBufFull.load()) +
         " triGate=" + String(meshTxDroppedTriGate.load()) + "\n";
    s += "Mesh Dedup: " + String(meshDedupCount()) + " MACs (" + (getMeshSessionDedup() ? "session" : "ttl") + ")\n";
    s += "Heartbeat: " + String(hbEnabled ? "Enabled" : "Disabled") + " " + String(hbInterval / 60000) + "min\n";
    s += "Vibration Broadcasts: " + String(vibrationEnabled ? "Enabled" : "Disabled") + "\n";
    if (lastVibrationTime > 0) {
        unsigned long vibrationTime = lastVibrationTime;
        unsigned long seconds = vibrationTime / 1000;
        unsigned long minutes = seconds / 60;
        unsigned long hours = minutes / 60;

        seconds = seconds % 60;
        minutes = minutes % 60;
        hours = hours % 24;

        char timeStr[12];
        snprintf(timeStr, sizeof(timeStr), "%02lu:%02lu:%02lu", hours, minutes, seconds);

        unsigned long agoSeconds = (millis() - lastVibrationTime) / 1000;

        s += "Vibration sensor: Active - Last: " + String(timeStr) + " (" + String(agoSeconds) + "s ago)\n";
    } else {
        s += "Vibration sensor: Standby\n";
    }

    if (sdAvailable) {
        static unsigned long lastSDTime = 0;
        if (millis() - lastSDTime > 300000 || cachedSDInfo.length() == 0) {
            lastSDTime = millis();
            cachedSDInfo = "";

            uint64_t cardSize = SD.cardSize() / (1024 * 1024);

            uint32_t logSize = 0;
            File logFile = SafeSD::open("/antihunter.log", FILE_READ);
            if (logFile) {
                logSize = logFile.size();
                logFile.close();
            }

            cachedSDInfo = "SD Card: " + String(cardSize) + "MB | ";
            if (logSize < 1024) {
                cachedSDInfo += "Log: " + String(logSize) + " bytes\n";
            } else {
                cachedSDInfo += "Log: " + String(logSize / 1024) + "KB\n";
            }
        }
        s += cachedSDInfo;
    } else {
        s += "SD Card: Not available\n";
    }
    s += "SD Card records: " + String(g_sdRecordsMoved.load()) + " moved from memory, " +
         String(g_sdRecordsNotSaved.load()) + " not saved\n";

    s += "GPS: ";
    if (gpsUsingManual()) {
        s += "Manual position\n";
    } else if (gpsValid) {
        s += "Locked";
        if (gps.hdop.isValid() && gps.hdop.hdop() > 0) {
            s += " ~" + String(gps.hdop.hdop() * 2.0f, 1) + "m";
        }
        s += "\n";
    } else {
        s += "Waiting for data\n";
    }

    s += "RTC: ";
    if (rtcAvailable) {
        if (rtcSynced) {
            s += "Synced";
        } else {
            // RTC has valid time from battery backup even without GPS sync
            time_t ep = getRTCEpoch();
            if (ep > 946684800) {
                s += "Synced";
            } else if (gpsValid) {
                s += "Not synced (waiting)";
            } else {
                s += "Not synced (no GPS)";
            }
        }
        s += " Time: " + getRTCTimeString() + "\n";
        if (lastRTCSync > 0) {
            s += "Last sync: " + String((millis() - lastRTCSync) / 1000) + "s ago\n";
        }
    } else {
        s += "Not available\n";
    }

    s += "Drone Detection: " + String(droneDetectionEnabled ? "Active" : "Inactive") + "\n";
    if (droneDetectionEnabled) {
        s += "Drones detected: " + String(droneDetectionCount) + "\n";
        int uniqueDronesCount;
        { std::lock_guard<std::mutex> dronesLock(detectedDronesMutex); uniqueDronesCount = (int)detectedDrones.size(); }
        s += "Unique drones: " + String(uniqueDronesCount) + "\n";
    }

    s += "Last scan secs: " + String((unsigned)lastScanSecs) + (lastScanForever ? " (forever)" : "") + "\n";

    if (millis() - lastTempTime > 10000 || cachedTempInfo.length() == 0) {
        lastTempTime = millis();
        float temp_c = temperatureRead();
        float temp_f = (temp_c * 9.0 / 5.0) + 32.0;
        cachedTempInfo = "ESP32 Temp: " + String(temp_c, 1) + "C / " + String(temp_f, 1) + "F\n";
    }
    s += cachedTempInfo;

    s += "SD: ";
    s += sdAvailable ? "mounted" : "UNAVAILABLE";
    if (SafeSD::mountFailureCount()) {
        s += " (" + String(SafeSD::mountFailureCount()) + " failed mounts - check or reformat the card)";
    }
    if (SafeSD::writeRetryCount()) {
        s += " (" + String(SafeSD::writeRetryCount()) + " write retries - the card stalls under load)";
    }
    s += "\n";

    s += "WiFi Channels: ";
    for (auto c : channelsSnapshot()) {
        s += String((int)c) + " ";
    }
    s += "\n";

    cachedDiag = s;
    return s;
}

uint32_t getPrevBootUptimeSec() { return g_prevUptimeSec; }
bool prevBootUptimeKnown() { return g_prevUptimeKnown; }
bool resultsWereRestored() { return g_resultsRestored; }

String getGPSData()
{
    return lastGPSData.get();
}


long nodeTZOffset(time_t epoch) {
    applyNodeTZ();
    struct tm lt, gt;
    localtime_r(&epoch, &lt);
    gmtime_r(&epoch, &gt);
    long days = lt.tm_yday - gt.tm_yday;
    if (lt.tm_year != gt.tm_year) days = (lt.tm_year > gt.tm_year) ? 1 : -1;
    return days * 86400L + (lt.tm_hour - gt.tm_hour) * 3600L + (lt.tm_min - gt.tm_min) * 60L;
}

String getRTCTimeString() {
    if (!rtcAvailable) return "RTC not available";
    if (rtcMutex && xSemaphoreTake(rtcMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        const DateTime now = rtc.now();
        xSemaphoreGive(rtcMutex);
        if (now.year() >= 2020 && now.year() <= 2099) return formatEpochLocalOrUTC(now.unixtime());
    }
    return rtcTimeString.get();
}

bool webPassValid(const String &pass) {
    return pass.length() >= 8 && pass.length() <= 63 && pass.indexOf(':') < 0;
}

String webPassEffective() {
    String pass = prefsGetString("webPass", "");
    return pass.length() > 0 ? pass : prefsGetString("apPass", AP_PASS);
}

void setWebPass(const String &pass) {
    prefs.putString("webPass", pass);
    webAuthApply();
}

void setWebAuthEnabled(bool on) {
    if (prefs.getBool("webAuth", false) != on) prefs.putBool("webAuth", on);
    webAuthApply();
    Serial.printf("[WEB] Login %s\n", on ? "required" : "off");
}

bool webPassCheck(const String &pass) {
    static uint8_t s_fails = 0;
    static int64_t s_lockUntil = 0;
    if (uptimeMs64() < s_lockUntil) {
        Serial.println("[WEB] Locked out after repeated wrong passwords");
        return false;
    }
    if (eraseConstEq(pass, webPassEffective())) {
        s_fails = 0;
        s_lockUntil = 0;
        return true;
    }
    if (++s_fails >= 5) {
        s_fails = 0;
        s_lockUntil = uptimeMs64() + 600000;
        Serial.println("[WEB] 5 wrong passwords - web login changes locked for 10 min");
    }
    return false;
}
