#include "hardware.h"
#include "radar.h"
#include "network.h"
#include <Arduino.h>
#include <ArduinoJson.h>
#include <WiFi.h>
#include <HardwareSerial.h>
#include "driver/gpio.h"
#include "nvs_flash.h"
#include <mutex>
#include <Wire.h>

// ── GPS ──────────────────────────────────────────────────────────────────────
TinyGPSPlus    gps;
#ifndef GPS_I2C
HardwareSerial GPS(1);
#endif
bool     gpsValid    = false;
float    gpsLat      = 0.0f;
float    gpsLon      = 0.0f;
String   lastGPSData = "No GPS data";
SemaphoreHandle_t gpsMutex = nullptr;

// ── SD ───────────────────────────────────────────────────────────────────────
#ifdef ARDUINO_XIAO_ESP32C5
// Dedicated SPI bus for SD on C5 — avoids shared-SPI init issues on RISC-V
static SPIClass sdSpi(FSPI);
#define SD_SPI_BUS sdSpi
#else
#define SD_SPI_BUS SPI
#endif
bool sdAvailable = false;

// ── Software clock (GPS-disciplined) ──────/
static volatile time_t   _clockBase  = 0;
static volatile uint32_t _clockSetAt = 0;

time_t getClockEpoch() {
    if (_clockBase == 0) return 0;
    return _clockBase + (millis() - _clockSetAt) / 1000;
}

bool setClockFromEpoch(time_t epoch) {
    if (epoch < 1000000000L) return false;
    _clockBase  = epoch;
    _clockSetAt = millis();
    Serial.printf("[TIME] Clock set: %lu\n", (unsigned long)epoch);
    return true;
}

String getFormattedTimestamp() {
    time_t epoch = getClockEpoch();
    if (epoch == 0) {
        uint32_t ts = millis();
        char buf[12];
        snprintf(buf, sizeof(buf), "%02d:%02d:%02d",
                 (int)((ts / 3600000) % 24), (int)((ts / 60000) % 60), (int)((ts / 1000) % 60));
        return String(buf);
    }
    struct tm *t = gmtime(&epoch);
    char buf[30];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
             t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
             t->tm_hour, t->tm_min, t->tm_sec);
    return String(buf);
}

static time_t gpsDateTimeToEpoch(int year, int month, int day, int hour, int min, int sec) {
    static const int DAYS_IN_MONTH[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    uint32_t days = 0;
    for (int y = 1970; y < year; y++) {
        bool leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
        days += leap ? 366 : 365;
    }
    bool leap = (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
    for (int m = 1; m < month; m++) {
        days += DAYS_IN_MONTH[m - 1];
        if (m == 2 && leap) days++;
    }
    days += (uint32_t)(day - 1);
    return (time_t)((uint64_t)days * 86400 + hour * 3600 + min * 60 + sec);
}

void disciplineClockFromGPS() {
    if (!gps.date.isValid() || !gps.time.isValid()) return;
    int year  = gps.date.year();
    int month = gps.date.month();
    int day   = gps.date.day();
    int hour  = gps.time.hour();
    int min   = gps.time.minute();
    int sec   = gps.time.second();
    if (year < 2020 || year > 2050) return;
    if (month < 1 || month > 12 || day < 1 || day > 31) return;
    if (hour > 23 || min > 59 || sec > 59) return;

    time_t epoch = gpsDateTimeToEpoch(year, month, day, hour, min, sec);
    // Only update if meaningful change or clock not set
    time_t current = getClockEpoch();
    if (current == 0 || abs((long)(epoch - current)) > 2) {
        setClockFromEpoch(epoch);
    }
}

// ── Identity ─────────────────────────────────────────────────────────────────
Preferences prefs;
String      nodeId = "";

String getNodeId() { return nodeId; }
void   setNodeId(const String &id) { nodeId = id; }

// ── Vibration ─────────────────────────────────────────────────────────────────
volatile bool vibrationDetected = false;
unsigned long lastVibrationTime  = 0;
unsigned long lastVibrationAlert = 0;

void IRAM_ATTR vibrationISR() {
    vibrationDetected = true;
    lastVibrationTime = millis();
}

// ── SafeSD ────────────────────────────────────────────────────────────────────
bool SafeSD::isAvailable() { return sdAvailable; }

void SafeSD::setAvailable(bool avail) { sdAvailable = avail; }

fs::File SafeSD::open(const char *path, const char *mode) {
    if (!sdAvailable) return fs::File();
    return SD.open(path, mode);
}

bool SafeSD::exists(const char *path) {
    if (!sdAvailable) return false;
    return SD.exists(path);
}

bool SafeSD::remove(const char *path) {
    if (!sdAvailable) return false;
    return SD.remove(path);
}

bool SafeSD::mkdir(const char *path) {
    if (!sdAvailable) return false;
    return SD.mkdir(path);
}

// ── initializeHardware ────────────────────────────────────────────────────────
void initializeHardware() {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        Serial.printf("[NVS] FATAL: 0x%x\n", err);
        while (1) delay(5000);
    }

    if (!prefs.begin("radarnode", false)) {
        Serial.println("[NVS] FATAL: cannot open namespace");
        while (1) delay(5000);
    }

    randomSeed(esp_random());

    String id = prefs.getString("nodeId", "");
    if (id.length() == 0) {
        char buf[8];
        snprintf(buf, sizeof(buf), "RN%03d", (int)(esp_random() % 900 + 100));
        id = buf;
        prefs.putString("nodeId", id);
    }
    setNodeId(id);
    Serial.printf("[HW] Node ID: %s\n", id.c_str());
}

// ── initializeSD ──────────────────────────────────────────────────────────────
void initializeSD() {
    Serial.println("[SD] Initializing...");
    pinMode(SD_CS_PIN, OUTPUT);
    digitalWrite(SD_CS_PIN, HIGH);

    for (int attempt = 1; attempt <= 3; attempt++) {
        SD.end();
        SD_SPI_BUS.end();
        delay(200 * attempt);
        Serial.printf("[SD] Attempt %d/3: SPI.begin(CLK=%d MISO=%d MOSI=%d CS=%d)\n",
                     attempt, SD_CLK_PIN, SD_MISO_PIN, SD_MOSI_PIN, SD_CS_PIN);
        SD_SPI_BUS.begin(SD_CLK_PIN, SD_MISO_PIN, SD_MOSI_PIN, SD_CS_PIN);
        gpio_pullup_en((gpio_num_t)SD_MISO_PIN);
        delay(200);
        if (SD.begin(SD_CS_PIN, SD_SPI_BUS, 400000)) {
            uint8_t  cardType = SD.cardType();
            uint64_t cardMB   = SD.cardSize() / (1024 * 1024);
            if (cardType != CARD_NONE && cardMB > 0) {
                Serial.printf("[SD] SUCCESS: type=%u %lluMB\n", cardType, (unsigned long long)cardMB);
                SafeSD::setAvailable(true);
                return;
            }
            Serial.printf("[SD] Attempt %d: begin() ok but no card present (type=%u %lluMB) — treating as absent\n",
                          attempt, cardType, (unsigned long long)cardMB);
            SD.end();
        } else {
            Serial.printf("[SD] Attempt %d: SD.begin() failed — card not detected or not responding\n", attempt);
        }
    }
    Serial.println("[SD] FAILED — continuing without SD");
    sdAvailable = false;
}

// ── initializeGPS ─────────────────────────────────────────────────────────────
#ifdef GPS_I2C
static const uint8_t GPS_I2C_ADDR = 0x42;
static uint8_t _gpsRxBuf[64];
static uint8_t _gpsRxLen = 0, _gpsRxPos = 0;

static int gpsReadByte() {
    if (_gpsRxPos < _gpsRxLen) return _gpsRxBuf[_gpsRxPos++];
    Wire.beginTransmission(GPS_I2C_ADDR);
    Wire.write(0xFD);
    if (Wire.endTransmission(false) != 0) return -1;
    if (Wire.requestFrom((int)GPS_I2C_ADDR, 2) != 2) return -1;
    uint16_t avail = ((uint16_t)Wire.read() << 8) | (uint16_t)Wire.read();
    if (avail == 0 || avail == 0xFFFF) return -1;
    uint8_t want = avail > sizeof(_gpsRxBuf) ? (uint8_t)sizeof(_gpsRxBuf) : (uint8_t)avail;
    Wire.beginTransmission(GPS_I2C_ADDR);
    Wire.write(0xFF);
    if (Wire.endTransmission(false) != 0) return -1;
    Wire.requestFrom((int)GPS_I2C_ADDR, (int)want);
    _gpsRxLen = 0; _gpsRxPos = 0;
    while (Wire.available() && _gpsRxLen < sizeof(_gpsRxBuf)) {
        uint8_t b = Wire.read();
        if (b != 0xFF) _gpsRxBuf[_gpsRxLen++] = b;
    }
    return (_gpsRxPos < _gpsRxLen) ? _gpsRxBuf[_gpsRxPos++] : -1;
}
#else
static int gpsReadByte() { return GPS.available() ? GPS.read() : -1; }
#endif

void gpsDrain() {
    int c;
    while ((c = gpsReadByte()) >= 0) gps.encode((char)c);
}

void initializeGPS() {
    Serial.println("[GPS] Initializing...");
    gpsMutex = xSemaphoreCreateMutex();
#ifdef GPS_I2C
    Wire.begin(GPS_SDA_PIN, GPS_SCL_PIN);
    Wire.setClock(400000);
    Wire.beginTransmission(GPS_I2C_ADDR);
    bool found = (Wire.endTransmission() == 0);
    Serial.printf("[GPS] u-blox I2C @0x%02X SDA:%d SCL:%d %s\n",
                  GPS_I2C_ADDR, GPS_SDA_PIN, GPS_SCL_PIN, found ? "ACK" : "NO-ACK(check wiring)");
#else
    GPS.setRxBufferSize(2048);
    GPS.begin(9600, SERIAL_8N1, GPS_RX_PIN, GPS_TX_PIN);
    Serial.printf("[GPS] UART RX:%d TX:%d\n", GPS_RX_PIN, GPS_TX_PIN);
#endif
    delay(500);

    unsigned long start = millis();
    bool sawSentence = false;
    while (millis() - start < 4000) {
        int c = gpsReadByte();
        if (c < 0) { delay(2); continue; }
        if (gps.encode((char)c)) { sawSentence = true; break; }
    }
    Serial.println(sawSentence ? "[GPS] NMEA detected" : "[GPS] No NMEA — check wiring / allow cold-start time");
}

// ── initializeVibrationSensor ─────────────────────────────────────────────────
void initializeVibrationSensor() {
    // GPIO2 on C5 new board is a JTAG pad but not a strapping pin — pulldown is safe
    pinMode(VIBRATION_PIN, INPUT_PULLDOWN);
    attachInterrupt(digitalPinToInterrupt(VIBRATION_PIN), vibrationISR, RISING);
    Serial.printf("[VIB] Sensor on GPIO%d initialized\n", VIBRATION_PIN);
}

// ── updateGPSLocation ────────────────────────────────────────────────────────
void updateGPSLocation() {
    static unsigned long lastDataTime = 0;
    static bool wasLocked = false;

    int ch;
    while ((ch = gpsReadByte()) >= 0) {
        if (!gps.encode((char)ch)) continue;
        lastDataTime = millis();
        bool nowLocked = gps.location.isValid();

        if (nowLocked) {
            if (gpsMutex && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                gpsLat   = gps.location.lat();
                gpsLon   = gps.location.lng();
                gpsValid = true;
                xSemaphoreGive(gpsMutex);
            }
            lastGPSData = "Lat: " + String(gpsLat, 6) + ", Lon: " + String(gpsLon, 6);
            if (!wasLocked) {
                String msg = getNodeId() + ": GPS: LOCKED Location="
                           + String(gpsLat, 6) + "," + String(gpsLon, 6);
                sendToMeshSerial(msg, false);
                logToSD("GPS locked: " + lastGPSData);
                broadcastToLog("[GPS] LOCKED " + lastGPSData);
            }
        } else {
            gpsValid    = false;
            lastGPSData = "No valid GPS fix";
            if (wasLocked) {
                sendToMeshSerial(getNodeId() + ": GPS: LOST", false);
                broadcastToLog("[GPS] LOST");
            }
        }
        wasLocked = nowLocked;
    }

    if (lastDataTime > 0 && millis() - lastDataTime > 30000 && gpsValid) {
        gpsValid    = false;
        lastGPSData = "No data for " + String((millis() - lastDataTime) / 1000) + "s";
    }
}

// ── checkAndSendVibrationAlert ────────────────────────────────────────────────
void checkAndSendVibrationAlert() {
    if (!vibrationDetected) return;
    vibrationDetected = false;
    unsigned long now = millis();
    if (now - lastVibrationAlert < 30000) return;  // 30s debounce — reduce during testing
    lastVibrationAlert = now;

    String alert = getNodeId() + ": VIBRATION detected";
    if (gpsValid) alert += " @" + String(gpsLat, 4) + "," + String(gpsLon, 4);
    sendToMeshSerial(alert, false);
    logToSD("Vibration: " + alert);
    broadcastToLog("[VIB] " + alert);
    Serial.printf("[VIB] %s\n", alert.c_str());
}

// ── logToSD ───────────────────────────────────────────────────────────────────
void logToSD(const String &data) {
    if (!SafeSD::isAvailable()) return;
    static File logFile;
    static uint32_t writeCount = 0;

    if (!logFile || writeCount % 50 == 0) {
        if (logFile) logFile.close();
        logFile = SafeSD::open("/radarnode.log", FILE_APPEND);
        if (!logFile) logFile = SafeSD::open("/radarnode.log", FILE_WRITE);
        if (!logFile) { Serial.println("[SD] Failed to open log"); return; }
    }

    String ts = getFormattedTimestamp();
    logFile.printf("[%s] %s\n", ts.c_str(), data.c_str());
    if (++writeCount % 10 == 0) logFile.flush();
}

// ── getDiagnostics ────────────────────────────────────────────────────────────
String getDiagnostics() {
    static std::mutex diagMx;
    static unsigned long lastTime = 0;
    static String cached = "";
    std::lock_guard<std::mutex> lock(diagMx);
    if (millis() - lastTime < 500 && cached.length() > 0) return cached;
    lastTime = millis();

    uint32_t up = millis() / 1000;
    char upBuf[12];
    snprintf(upBuf, sizeof(upBuf), "%02lu:%02lu:%02lu", (unsigned long)(up/3600),
             (unsigned long)((up%3600)/60), (unsigned long)(up%60));

    String s;
    s.reserve(512);
    s += "Node: " + getNodeId() + "\n";
    s += "Uptime: " + String(upBuf) + "\n";
    s += "AP IP: " + WiFi.softAPIP().toString() + "\n";
    s += "Clock: " + getFormattedTimestamp() + "\n";
    s += "GPS: " + String(gpsValid ? "Locked" : "Searching") + "\n";
    if (gpsValid) s += "Location: " + String(gpsLat, 5) + "," + String(gpsLon, 5) + "\n";
    s += "SD: " + String(sdAvailable ? "OK" : "Not available") + "\n";
    if (lastVibrationTime > 0) {
        unsigned long ago = (millis() - lastVibrationTime) / 1000;
        s += "Vibration: Last " + String(ago) + "s ago\n";
    } else {
        s += "Vibration: Standby\n";
    }
    s += getRadarDiagLine() + "\n";
    s += "Heap: " + String(ESP.getFreeHeap() / 1024) + "KB free\n";
    cached = s;
    return s;
}

String getGPSData() { return lastGPSData; }

// ── saveRadarPrefs ─────────────────────────────────────────────────────────────
void saveRadarPrefs(uint8_t maxDist, uint8_t dir, uint8_t minSpd,
                    uint8_t delay, uint8_t trigger, uint8_t snr,
                    float alarmDist, float alarmSpd) {
    prefs.putUChar("rMaxDist",   maxDist);
    prefs.putUChar("rDir",       dir);
    prefs.putUChar("rMinSpd",    minSpd);
    prefs.putUChar("rDelay",     delay);
    prefs.putUChar("rTrigger",   trigger);
    prefs.putUChar("rSnr",       snr);
    prefs.putFloat("rAlarmDist", alarmDist);
    prefs.putFloat("rAlarmSpd",  alarmSpd);
}
