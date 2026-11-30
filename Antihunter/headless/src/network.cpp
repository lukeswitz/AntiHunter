#include "network.h"
#include "meshcore_link.h"
#include "fleet_relay.h"
#include "fleet_devices.h"
#include "lora_airtime.h"
#include "cache_heap.h"
#include "scan_names.h"
#include "baseline.h"
#include "triangulation.h"
#include "hardware.h"
#include "scanner.h"
#include "main.h"
#include "detect.h"
#include "csi.h"
#include "pcap.h"
#include "campaign.h"
#include "ble_class.h"
#include "human_cmd.h"
#include <RTClib.h>
#include <algorithm>
#include <esp_timer.h>

extern "C"
{
#include "esp_wifi_types.h"
#include "esp_coexist.h"
#include "hal/usb_serial_jtag_ll.h"
}

// LoRa RF Config
bool meshEnabled = true;
bool hbEnabled = false;
uint32_t hbInterval = 1800000;
// Runtime gate for vibration mesh broadcasts (NVS key: "vibEnabled").
// Detection and USB logging always run; this only controls Serial1 TX.
bool vibrationEnabled = true;
static unsigned long lastMeshSend = 0;
unsigned long meshSendInterval = 3000;
const int MAX_MESH_SIZE = 230; // packs more DEVICE rows/frame; stays under Meshtastic 237B text-payload cap
static String nodeId = "";
static std::atomic<bool> g_eraseWipeBusy{false};

// Per-MAC deduplication tracking for mesh notifications
struct MeshTargetState {
    unsigned long lastSent;
    int8_t lastRssi;
    float lastLat;
    float lastLon;
    bool hadGPS;
};
static std::map<uint64_t, MeshTargetState> meshTargetStates;
const int RSSI_CHANGE_THRESHOLD = 5;  // dBm
const float GPS_CHANGE_THRESHOLD = 0.0001;  // ~10 meters
const unsigned long PER_TARGET_MIN_INTERVAL = 30000;  // 30 seconds per target

// Scanner vars
extern std::atomic<bool> scanning;
extern std::atomic<int> totalHits;
extern UniqueMacsSet uniqueMacs;
bool triangulationOrchestratorAssigned = false;

// Module refs
extern Preferences prefs;
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern std::vector<uint8_t> CHANNELS;
extern TaskHandle_t workerTaskHandle;
extern TaskHandle_t blueTeamTaskHandle;

static const char *scanStateText() {
    return (scanning.load() || workerTaskHandle || blueTeamTaskHandle) ? "ACTIVE" : "IDLE";
}
extern String macFmt6(const uint8_t *m);
extern bool parseMac6(const String &in, uint8_t out[6]);
extern void parseChannelsCSV(const String &csv);

// Mesh serial processing
SerialRateLimiter rateLimiter;
SemaphoreHandle_t serial1Mutex = nullptr;
SerialRateLimiter::SerialRateLimiter() : tokens(MAX_TOKENS), lastRefill(millis()) {}

bool SerialRateLimiter::canSend(size_t messageLength) {
    refillTokens();
    return tokens >= messageLength;
}

void SerialRateLimiter::consume(size_t messageLength) {
    if (tokens >= messageLength) {
        tokens -= messageLength;
    }
}

void SerialRateLimiter::refillTokens() {
    unsigned long now = millis();
    if (now - lastRefill >= REFILL_INTERVAL) {
        tokens = min(tokens + TOKENS_PER_REFILL, MAX_TOKENS);
        lastRefill = now;
    }
}

void SerialRateLimiter::flush() {
    tokens = MAX_TOKENS;
    lastRefill = millis();
    Serial.println("[MESH] Rate limiter flushed");
}

bool sendToSerial1(const String &message, bool canDelay) {
    if (!meshEnabled) {
        return false;
    }
    if (serial1Mutex == nullptr) {
        return false;
    }

    bool isTriangulationMessage = message.indexOf("STOP_ACK") >= 0 ||
                                  message.indexOf("TRI_START_ACK") >= 0 ||
                                  message.indexOf("@ALL TRIANGULATE_START") >= 0 ||
                                  message.indexOf("@ALL TRI_CYCLE_START") >= 0 ||
                                  message.indexOf("TRIANGULATE_STOP") >= 0 ||
                                  message.indexOf("TRIANGULATE_RESULTS") >= 0 ||
                                  message.indexOf(": T_F:") >= 0 ||
                                  message.indexOf(": T_C:") >= 0 ||
                                  message.indexOf(": T_D:") >= 0 ||
                                  message.indexOf("TIME_SYNC_REQ:") >= 0 ||
                                  message.indexOf("TIME_SYNC_RESP:") >= 0;

    if (triangulationActive && !isTriangulationMessage) {
        meshTxDroppedTriGate.fetch_add(1);
        return false;
    }

    bool isPriority = isTriangulationMessage;
    size_t msgLen = message.length() + 2;

    TickType_t timeout = isPriority ? pdMS_TO_TICKS(5000) : pdMS_TO_TICKS(1000);
    if (xSemaphoreTake(serial1Mutex, timeout) != pdTRUE) {
        Serial.printf("[MESH] Mutex timeout\n");
        return false;
    }

    // Phase 1 + review fix A: rate-limit check INSIDE mutex so canSend/consume are atomic.
    if (!isPriority && !rateLimiter.canSend(msgLen)) {
        meshTxDroppedRateLimit.fetch_add(1);
        Serial.printf("[MESH] DROP rate-limit: barrel_free=%u/%u need=%u msg=\"%.32s\"\n",
                      rateLimiter.available(), SerialRateLimiter::capacity(), (unsigned)msgLen, message.c_str());
        xSemaphoreGive(serial1Mutex);
        return false;
    }

    if (isPriority) {
        uint32_t waitStart = millis();
        while (Serial1.availableForWrite() < (int)msgLen) {
            if (millis() - waitStart > 5000) {
                Serial.printf("[MESH] Priority message timeout waiting for buffer space\n");
                xSemaphoreGive(serial1Mutex);
                return false;
            }
            xSemaphoreGive(serial1Mutex);
            delay(10);
            if (xSemaphoreTake(serial1Mutex, timeout) != pdTRUE) {
                Serial.printf("[MESH] Mutex timeout on retry\n");
                return false;
            }
        }
    } else {
        if (Serial1.availableForWrite() < (int)msgLen) {
            meshTxDroppedBufFull.fetch_add(1);
            Serial.printf("[MESH] DROP buf-full: avail=%d need=%u msg=\"%.32s\"\n",
                          Serial1.availableForWrite(), (unsigned)msgLen, message.c_str());
            xSemaphoreGive(serial1Mutex);
            return false;
        }
    }

    static uint32_t s_radioLastTxMs = 0;
    static size_t s_radioBurstBytes = 0;
    if (canDelay) {
        while (s_radioBurstBytes + msgLen > MESH_RADIO_PACKET_BYTES &&
               millis() - s_radioLastTxMs < MESH_RADIO_READ_IDLE_MS) {
            xSemaphoreGive(serial1Mutex);
            delay(20);
            if (xSemaphoreTake(serial1Mutex, timeout) != pdTRUE) {
                Serial.printf("[MESH] Mutex timeout on radio pacing\n");
                return false;
            }
        }
    }
    if (millis() - s_radioLastTxMs >= MESH_RADIO_READ_IDLE_MS) s_radioBurstBytes = 0;

    if (g_meshcoreTransport) meshcoreWriteText(message);
    else Serial1.println(message);
    Serial.printf("[MESH TX] %s\n", message.c_str());

    Serial1.flush();
    s_radioLastTxMs = millis();
    s_radioBurstBytes += msgLen;

    // Review fix A (completion): consume INSIDE mutex so canSend/consume are fully atomic.
    if (!isPriority) {
        rateLimiter.consume(msgLen);
    }

    {
        uint32_t total = meshDrainTotal.load();
        if (total > 0) {
            uint32_t idx = meshDrainSent.load() + meshMsgUnits(message);
            if (idx > total) idx = total;
            Serial.printf("[MESH] barrel_free=%u/%uB  drain %u/%u\n",
                          rateLimiter.available(), SerialRateLimiter::capacity(), idx, total);
        } else {
            Serial.printf("[MESH] barrel_free=%u/%uB\n",
                          rateLimiter.available(), SerialRateLimiter::capacity());
        }
    }

    xSemaphoreGive(serial1Mutex);

    // No unconditional post-delay: Serial1.flush() drains the FIFO; meshTxTask vTaskDelayUntil owns inter-frame pacing.

    return true;
}

// ------------- Network ------------- 

void initializeNetwork()
{ 
  esp_coex_preference_set(ESP_COEX_PREFER_BALANCE);
  Serial.println("Initializing mesh UART...");
  initializeMesh();
  delay(150);

  // STA MAC is randomized when WiFi actually starts (sentinel bring-up / radioStartWiFi);
  // randomizing here is a no-op because the WiFi stack is not yet initialized.
  Serial.println("Headless mesh mode ready");
}


struct MeshTxItem {
    char msg[MAX_MESH_SIZE + 8];
    MeshPriority prio;
};

// Phase 2: three priority queues replace the single FIFO. Drain order CTRL > EVENT > BULK.
static const uint16_t MESH_Q_DEPTH[3] = {16, 32, 208};
static QueueHandle_t meshQ[3] = {nullptr, nullptr, nullptr};

// Legacy symbol kept for compatibility — points at BULK queue for any external reader.
QueueHandle_t meshTxQueue = nullptr;
TaskHandle_t meshTxTaskHandle = nullptr;
std::atomic<uint32_t> meshTxDepthHigh(0);
std::atomic<uint32_t> meshTxSentLifetime(0);
std::atomic<uint32_t> meshTxDroppedFull(0);

// Phase 1: consumer-task tick. ~80 ms inter-frame cadence, leaky-bucket pacing.
static uint32_t meshTxTickMs = 80;
static const uint32_t MESH_BULK_INTERVAL_MS = 2200;

static bool meshIsDeviceFrame(const String &msg) {
    const int p = msg.indexOf(": DV");
    return p >= 0 && p + 4 < (int)msg.length() && isdigit((unsigned char)msg[p + 4]);
}

static MeshPriority classifyMeshMessage(const String &msg) {
    if (meshIsDeviceFrame(msg)) return PRIO_BULK;
    // Fast path: DEVICE dumps dominate; skip the keyword scan and avoid SSID-name false positives.
    if (msg.indexOf("DEVICE:") >= 0) return PRIO_BULK;
    if (msg.indexOf("T_F:") >= 0 || msg.indexOf("T_C:") >= 0 || msg.indexOf("T_D:") >= 0 ||
        msg.indexOf("STOP_ACK") >= 0 || msg.indexOf("TRI_START_ACK") >= 0 ||
        msg.indexOf("TRIANGULATE_START") >= 0 || msg.indexOf("TRIANGULATE_STOP") >= 0 ||
        msg.indexOf("TRI_CYCLE_START") >= 0) {
        return PRIO_CONTROL;
    }
    if (msg.indexOf("ATTACK") >= 0 || msg.indexOf("DEAUTH") >= 0 || msg.indexOf("DETECT") >= 0 ||
        msg.indexOf("EAPOL") >= 0 || msg.indexOf("HSHK") >= 0 || msg.indexOf("KARMA") >= 0 ||
        msg.indexOf("VIBRATION") >= 0 || msg.indexOf("GPS:") >= 0 ||
        msg.indexOf("RTC_SYNC") >= 0 || msg.indexOf("STARTUP") >= 0 || msg.indexOf("Target:") >= 0 ||
        msg.indexOf("EVILTWIN") >= 0 || msg.indexOf("PMKID") >= 0 || msg.indexOf("OWE_ABUSE") >= 0 ||
        msg.indexOf("KRACK") >= 0 || msg.indexOf("PWNAGOTCHI") >= 0 || msg.indexOf("PROBE_FLOOD") >= 0 ||
        msg.indexOf("ATTACKER_HUNT") >= 0 ||
        msg.indexOf("IDHASH") >= 0 || msg.indexOf("BLOOM") >= 0 || msg.indexOf("RECON") >= 0 ||
        msg.indexOf("FRAGATTACK") >= 0 || msg.indexOf("SSID_CONFUSION") >= 0 || msg.indexOf("SAE_DOS") >= 0 ||
        msg.indexOf("BLE_MALFORMED") >= 0) {
        return PRIO_EVENT;
    }
    return PRIO_BULK;
}

uint32_t meshMsgUnits(const String &msg) {
    if (meshIsDeviceFrame(msg)) {
        uint32_t rows = 0;
        for (size_t i = 0; i < msg.length(); i++) rows += msg[i] == '|';
        return rows ? rows : 1;
    }
    if (msg.indexOf("DEVICE:") < 0) return 1;
    int count = 1, idx = 0;
    while ((idx = msg.indexOf('\n', idx)) >= 0) { count++; idx++; }
    return (uint32_t)count;
}

bool meshEnqueuePrio(const String &msg, MeshPriority prio) {
    if (!meshEnabled) return false;
    if (msg.length() == 0 || msg.length() > MAX_MESH_SIZE) return false;
    if (meshQ[prio] == nullptr) {
        return sendToSerial1(msg, false);
    }
    MeshTxItem item;
    strncpy(item.msg, msg.c_str(), sizeof(item.msg) - 1);
    item.msg[sizeof(item.msg) - 1] = '\0';
    item.prio = prio;

    bool enqueued = (xQueueSend(meshQ[prio], &item, 0) == pdTRUE);

    // Review fix C (corrected): cross-queue eviction was incorrect — evicting BULK does NOT
    // free a slot in meshQ[CTRL]/meshQ[EVENT] since they're independent FreeRTOS queues.

    if (!enqueued) {
        meshTxDroppedFull.fetch_add(1);
        Serial.printf("[MESH] Queue full (prio=%u), dropped: %s\n", (unsigned)prio, msg.substring(0, 50).c_str());
        return false;
    }

    meshDrainTotal.fetch_add(meshMsgUnits(msg));
    uint32_t depth = meshTxQueueDepth();
    uint32_t prev = meshTxDepthHigh.load();
    while (depth > prev && !meshTxDepthHigh.compare_exchange_weak(prev, depth)) {}
    meshTxDraining.store(depth > 0);
    return true;
}

bool meshEnqueue(const String &msg, bool priority) {
    MeshPriority p = classifyMeshMessage(msg);
    if (priority && p == PRIO_BULK) {
        p = PRIO_EVENT;
    }
    return meshEnqueuePrio(msg, p);
}

uint32_t meshTxQueueDepth() {
    uint32_t d = 0;
    for (int i = 0; i < 3; i++) {
        if (meshQ[i]) d += uxQueueMessagesWaiting(meshQ[i]);
    }
    return d;
}

bool meshTxPending() { return meshTxDraining.load() || meshTxQueueDepth() > 0; }

void meshTxFlushQueue() {
    uint32_t dropped = 0;
    for (int i = 0; i < 3; i++) {
        if (i == PRIO_CONTROL || meshQ[i] == nullptr) continue;
        dropped += uxQueueMessagesWaiting(meshQ[i]);
        xQueueReset(meshQ[i]);
    }

    uint32_t remaining = meshQ[PRIO_CONTROL] ? uxQueueMessagesWaiting(meshQ[PRIO_CONTROL]) : 0;

    meshTxDepthHigh.store(remaining);
    meshDrainSent.store(0);
    meshDrainTotal.store(remaining);
    meshTxDraining.store(remaining > 0);
    Serial.printf("[MESH] TX queue flushed: dropped %u, kept %u control\n",
                  (unsigned)dropped, (unsigned)remaining);
}

static uint32_t meshBulkGapMs(size_t len) {
    uint32_t air = g_meshcoreTransport ? meshcoreAirtimeMs((uint16_t)len)
                                       : loraAirtimeMs((uint32_t)len + kMeshtasticOverhead, kLongFastSf, kLongFastBwHz,
                                                       kLongFastCr, kLongFastPreamble);
    if (air == 0) return MESH_BULK_INTERVAL_MS;
    const uint32_t gap = air + air * 2 / 5;
    return gap < meshTxTickMs ? meshTxTickMs : gap;
}

static bool drainOne(QueueHandle_t q, size_t *sentLen = nullptr) {
    if (q == nullptr) return false;
    MeshTxItem item;
    if (xQueueReceive(q, &item, 0) != pdTRUE) return false;
    String msg(item.msg);
    if (sentLen) *sentLen = msg.length();
    uint32_t units = meshMsgUnits(msg);
    if (sendToSerial1(msg, false)) {
        meshTxSentLifetime.fetch_add(1);
        meshDrainSent.fetch_add(units);
    } else {
        // Review fix B: send failed, msg lost. Keep meshDrainTotal in sync so cleanup fires.
        uint32_t total = meshDrainTotal.load();
        while (total >= units && !meshDrainTotal.compare_exchange_weak(total, total - units)) {}
    }
    return true;
}

static void meshTxTask(void *pv) {
    (void)pv;
    Serial.println("[MESH] TX task started");
    for (;;) {
        if (stopMeshDrain.load()) {
            meshTxFlushQueue();
            stopMeshDrain.store(false);
        }
        // Drain priority order: CONTROL preempts EVENT preempts BULK.
        // CONTROL (triangulation) is latency-critical and bypasses the send interval.
        // EVENT (alerts) is paced at meshSendInterval. BULK (device dumps) drains fast at
        // MESH_BULK_INTERVAL_MS so a big device-scan backlog clears quickly; the LoRa rate
        // limiter still caps physical throughput so frames are not dropped.
        bool drainedControl = drainOne(meshQ[PRIO_CONTROL]);
        bool drainedEvent = false, drainedBulk = false;
        size_t bulkLen = 0;
        if (!drainedControl) {
            drainedEvent = drainOne(meshQ[PRIO_EVENT]);
            if (!drainedEvent) drainedBulk = drainOne(meshQ[PRIO_BULK], &bulkLen);
        }

        uint32_t depth = meshTxQueueDepth();
        if (depth == 0) {
            meshTxDraining.store(false);
            uint32_t sent = meshDrainSent.load();
            uint32_t total = meshDrainTotal.load();
            if (sent >= total && total > 0) {
                meshTxDepthHigh.store(0);
                meshDrainSent.store(0);
                meshDrainTotal.store(0);
            }
        } else {
            meshTxDraining.store(true);
        }

        // CONTROL fast; EVENT honors meshSendInterval; BULK drains at MESH_BULK_INTERVAL_MS.
        uint32_t waitMs;
        if (drainedControl) waitMs = meshTxTickMs;
        else if (drainedEvent) waitMs = (uint32_t)meshSendInterval;
        else if (drainedBulk) waitMs = meshBulkGapMs(bulkLen);
        else waitMs = meshTxTickMs;
        if (waitMs < meshTxTickMs) waitMs = meshTxTickMs;
        vTaskDelay(pdMS_TO_TICKS(waitMs));
    }
}

void initializeMesh() {
    if (serial1Mutex == nullptr) {
        serial1Mutex = xSemaphoreCreateMutex();
    }

    Serial1.end();
    delay(100);

    Serial1.setRxBufferSize(2048);
    Serial1.setTxBufferSize(4096);
    Serial1.begin(115200, SERIAL_8N1, MESH_RX_PIN, MESH_TX_PIN);
    Serial1.setTimeout(100);

    delay(100);
    while (Serial1.available()) {
        Serial1.read();
    }

    delay(500);

    for (int i = 0; i < 3; i++) {
        if (meshQ[i] == nullptr) {
            meshQ[i] = xQueueCreateWithCaps(MESH_Q_DEPTH[i], sizeof(MeshTxItem), AH_ALLOC_CAPS);
            if (meshQ[i] == nullptr) {
                Serial.printf("[MESH] PSRAM queue alloc failed for prio=%d, falling back to internal heap\n", i);
                meshQ[i] = xQueueCreate(MESH_Q_DEPTH[i], sizeof(MeshTxItem));
            }
        }
    }
    meshTxQueue = meshQ[PRIO_BULK];

    if (meshTxTaskHandle == nullptr && meshQ[PRIO_BULK] != nullptr) {
        ahCreateResidentTask(meshTxTask, "meshTx", 6144, nullptr, 1, &meshTxTaskHandle, SCAN_CORE);
    }

    Serial.println("[MESH] UART initialized");
    Serial.printf("[MESH] Config: 115200 baud on GPIO RX=%d TX=%d, queues=[ctrl:%u event:%u bulk:%u] tick=%ums\n",
                  MESH_RX_PIN, MESH_TX_PIN, MESH_Q_DEPTH[0], MESH_Q_DEPTH[1], MESH_Q_DEPTH[2], meshTxTickMs);
}

// --- Command Handlers ---

static void handleConfigChannels(const String &command)
{
  String channels = command.substring(16);
  prefs.putString("channels", channels);
  if (!(scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive)) {
      parseChannelsCSV(channels);
  }
  saveConfiguration();
  Serial.printf("[MESH] Updated channels: %s\n", channels.c_str());
  sendToSerial1(nodeId + ": CONFIG_ACK:CHANNELS:" + channels, true);
}

static void handleConfigTargets(const String &command)
{
  String targets = command.substring(15);
  targets.replace("|", "\n");
  if (prefs.putString("maclist", targets) != targets.length()) {
    sendToSerial1(nodeId + ": CONFIG_ACK:TARGETS:FAILED", true);
    return;
  }
  if (!(scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive)) {
      saveTargetsList(targets);
  }
  saveConfiguration();
  Serial.printf("[MESH] Updated targets list\n");
  sendToSerial1(nodeId + ": CONFIG_ACK:TARGETS:OK", true);
}

static void handleConfigBand(const String &command)
{
  uint8_t mode = (uint8_t)command.substring(12).toInt();
  if (mode > 2) {
    sendToSerial1(nodeId + ": CONFIG_ACK:BAND:INVALID", true);
    return;
  }
  setBandMode(mode);
  saveConfiguration();
  Serial.printf("[MESH] Band mode set to %u\n", rfConfig.bandMode);
  sendToSerial1(nodeId + ": CONFIG_ACK:BAND:" + String(rfConfig.bandMode), true);
}

static void handleConfigDedupTtl(const String &command)
{
  long ttl = command.substring(17).toInt();
  if (ttl < 0 || ttl > (long)MESH_DEDUP_TTL_MAX_S) {
    sendToSerial1(nodeId + ": CONFIG_ACK:DEDUP_TTL:INVALID", true);
    return;
  }
  setMeshDedupTtlSec((uint32_t)ttl);
  prefs.putUInt("meshDedupTtl", (uint32_t)ttl);
  saveConfiguration();
  Serial.printf("[MESH] Mesh dedup TTL set to %lds\n", ttl);
  sendToSerial1(nodeId + ": CONFIG_ACK:DEDUP_TTL:" + String(ttl), true);
}

static void handleConfigSessionDedup(const String &command)
{
  int v = command.substring(command.indexOf(':') + 1).toInt();
  bool on = (v != 0);
  setMeshSessionDedup(on);
  prefs.putBool("meshSessDedup", on);
  saveConfiguration();
  Serial.printf("[MESH] Session dedup %s\n", on ? "ON" : "OFF");
  sendToSerial1(nodeId + ": CONFIG_ACK:SESSION_DEDUP:" + String(on ? 1 : 0), true);
}

static void handleMeshDedupClear()
{
  meshDedupClear();
  Serial.println("[MESH] Dedup cache cleared");
  sendToSerial1(nodeId + ": DEDUP_CLEAR_ACK:OK", true);
}

static void handleDeviceDbClear()
{
  const bool ok = clearDeviceDB();
  sendToSerial1(nodeId + ": DEVICE_DB_CLEAR_ACK:" + (ok ? "OK" : "FAILED"), true);
}

static void handleProbeDbClear()
{
  const bool ok = clearProbeDB();
  sendToSerial1(nodeId + ": PROBE_DB_CLEAR_ACK:" + (ok ? "OK" : "FAILED"), true);
}

static void handleBaselineReset()
{
  if (scanning || workerTaskHandle) {
    sendToSerial1(nodeId + ": BASELINE_RESET_ACK:BUSY", true);
    return;
  }
  resetBaselineDetection();
  sendToSerial1(nodeId + ": BASELINE_RESET_ACK:OK", true);
}

static void handleRandomizationReset()
{
  if (scanning || workerTaskHandle) {
    sendToSerial1(nodeId + ": RANDOMIZATION_RESET_ACK:BUSY", true);
    return;
  }
  resetRandomizationDetection();
  sendToSerial1(nodeId + ": RANDOMIZATION_RESET_ACK:OK", true);
}

static void handleConfigNodeId(const String &command)
{
  String nodeID = command.substring(14);

  if (nodeID.length() >= 2 && nodeID.length() <= 5) {
    bool valid = true;
    for (int i = 0; i < nodeID.length(); i++) {
      if (!isalnum(nodeID[i])) {
        valid = false;
        break;
      }
    }

    if (valid) {
      setNodeId(nodeID);
      saveConfiguration();
      Serial.printf("[MESH] Updated Node ID\n");
      sendToSerial1(nodeId + ": CONFIG_ACK:NODE_ID:OK", true);
    } else {
      sendToSerial1(nodeId + ": CONFIG_ACK:NODE_ID:INVALID_CHARS", true);
    }
  } else {
    sendToSerial1(nodeId + ": CONFIG_ACK:NODE_ID:INVALID_LENGTH", true);
  }
}

static void handleConfigRssi(const String &command)
{
  String rssiThresh = command.substring(12);
  int value = rssiThresh.toInt();
  if (value >= -128 && value <= -10) {
    setGlobalRssiThreshold((int8_t)value);
    saveConfiguration();
    Serial.printf("[MESH] Updated RSSI threshold\n");
    sendToSerial1(nodeId + ": CONFIG_ACK:RSSI:OK", true);
  } else {
    sendToSerial1(nodeId + ": CONFIG_ACK:RSSI:INVALID_RANGE", true);
  }
}

static int parseRadioMode(const String &s)
{
  String t = s;
  t.trim();
  if (t.length() == 0) return -1;
  for (size_t i = 0; i < t.length(); i++) {
    if (!isDigit(t[i])) return -1;
  }
  return t.toInt();
}

static void handleScanStart(const String &command)
{
  String params = command.substring(11);
  int modeDelim = params.indexOf(':');
  int secsDelim = params.indexOf(':', modeDelim + 1);
  int channelDelim = params.indexOf(':', secsDelim + 1);

  if (modeDelim > 0 && secsDelim > 0)
  {
    int mode = parseRadioMode(params.substring(0, modeDelim));
    int secs = params.substring(modeDelim + 1, secsDelim).toInt();
    if (secs < 0) secs = 0;
    if (secs > 86400) secs = 86400;
    String third = (channelDelim > 0) ? params.substring(secsDelim + 1, channelDelim) : params.substring(secsDelim + 1);
    String channels = "1,2,3,4,5,6,7,8,9,10,11";
    bool forever = false;
    if (third == "FOREVER") {
      forever = true;
    } else {
      if (third.length()) channels = third;
      forever = (channelDelim > 0 && params.substring(channelDelim + 1) == "FOREVER");
    }

    if (mode >= 0 && mode <= 2)
    {
      if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
        Serial.println("[MESH] Radio busy, rejecting SCAN_START");
        sendToSerial1(nodeId + ": SCAN_ACK:BUSY", true);
      } else {
        currentScanMode = (ScanMode)mode;
        parseChannelsCSV(channels);
        stopRequested = false;
        scanning = true;
        listScanTriMode = false;
        if (ahCreateTask(listScanTask, "scan", 8192, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1, true) != pdPASS) {
            scanning = false;
            workerTaskHandle = nullptr;
            scanSetCountdown(0, false);
            Serial.println("[SCAN] task create failed: scan");
            sendToSerial1(nodeId + ": SCAN_ACK:FAILED", true);
            return;
        }
        Serial.printf("[MESH] Started scan via mesh command\n");
        sendToSerial1(nodeId + ": SCAN_ACK:STARTED", true);
      }
    }
    else sendToSerial1(nodeId + ": SCAN_ACK:INVALID", true);
  }
  else sendToSerial1(nodeId + ": SCAN_ACK:INVALID", true);
}

static void handleBaselineStart(const String &command)
{
  String params = command.substring(15);
  int durationDelim = params.indexOf(':');
  int secs = params.substring(0, durationDelim > 0 ? durationDelim : params.length()).toInt();
  bool forever = (durationDelim > 0 && params.substring(durationDelim + 1) == "FOREVER");

  if (secs < 0)
    secs = 0;
  if (secs > 86400)
    secs = 86400;
  // Minimum 60 seconds to prevent rapid cycling and message flooding
  if (!forever && secs > 0 && secs < 60) {
    Serial.printf("[MESH] Warning: baseline duration %ds too short, using 60s minimum\n", secs);
    secs = 60;
  }

  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    Serial.println("[MESH] Radio busy, rejecting BASELINE_START");
    sendToSerial1(nodeId + ": BASELINE_ACK:BUSY", true);
  } else {
    stopRequested = false;
    scanning = true;
    if (ahCreateTask(baselineDetectionTask, "baseline", 12288, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1, true) != pdPASS) {
        scanning = false;
        workerTaskHandle = nullptr;
        scanSetCountdown(0, false);
        Serial.println("[SCAN] task create failed: baseline");
        sendToSerial1(nodeId + ": BASELINE_ACK:FAILED", true);
        return;
    }
    Serial.printf("[MESH] Started baseline detection via mesh command (%ds)\n", secs);
    sendToSerial1(nodeId + ": BASELINE_ACK:STARTED", true);
  }
}

static void handleBaselineWatch(const String &command)
{
  (void)command;
  if (baselineSetMarker()) sendToSerial1(nodeId + ": BASELINE_ACK:WATCHING", true);
  else sendToSerial1(nodeId + ": BASELINE_ACK:NOT_RUNNING", true);
}

static void handleBaselineStatus(const String &command)
{
  char status_msg[MAX_MESH_SIZE];

  bool snapScanning;
  bool snapPhase1Complete;
  bool snapEstablished;
  uint32_t snapDeviceCount;
  uint32_t snapAnomalyCount;
  {
    std::lock_guard<std::mutex> lock(baselineMutex);
    snapScanning = baselineStats.isScanning;
    snapPhase1Complete = baselineStats.phase1Complete;
    snapEstablished = baselineEstablished;
    snapDeviceCount = baselineDeviceCount;
    snapAnomalyCount = anomalyCount;
  }

  const char* phase1Status;
  if (!snapScanning) {
    phase1Status = "INACTIVE";
  } else if (!snapPhase1Complete) {
    phase1Status = "ACTIVE";
  } else {
    phase1Status = "COMPLETE";
  }

  snprintf(status_msg, sizeof(status_msg),
           "%s: BASELINE_STATUS: Scanning:%s Established:%s Devices:%u Anomalies:%u Phase1:%s",
           nodeId.c_str(),
           snapScanning ? "YES" : "NO",
           snapEstablished ? "YES" : "NO",
           snapDeviceCount,
           snapAnomalyCount,
           phase1Status);
  sendToSerial1(String(status_msg), true);
}

static void handlePcapStart(const String &command)
{
  String params = command.substring(11);
  uint8_t radio = PCAP_RADIO_WIFI;
  uint8_t band = PCAP_BAND_24;
  int secs = 300;
  bool forever = false;
  String channels;

  int field = 0;
  int start = 0;
  while (start <= (int)params.length()) {
    int delim = params.indexOf(':', start);
    String tok = params.substring(start, delim > 0 ? delim : params.length());
    tok.trim();
    if (tok == "FOREVER") {
      forever = true;
    } else if (tok.startsWith("CH")) {
      channels = tok.substring(2);
    } else if (tok.length()) {
      int v = tok.toInt();
      if (field == 0) radio = (v == PCAP_RADIO_BLE) ? PCAP_RADIO_BLE : PCAP_RADIO_WIFI;
      else if (field == 1) secs = v;
      else if (field == 2 && v >= 0 && v <= PCAP_BAND_BOTH) band = (uint8_t)v;
    }
    field++;
    if (delim < 0) break;
    start = delim + 1;
  }

  if (secs < 0) secs = 0;
  if (secs > 86400) secs = 86400;

  if (forever || secs == 0) {
    Serial.println("[MESH] PCAP_START needs a duration, rejecting");
    sendToSerial1(nodeId + ": PCAP_ACK:FAILED", true);
    return;
  }

  if (!SafeSD::isAvailable()) {
    Serial.println("[MESH] No SD, rejecting PCAP_START");
    sendToSerial1(nodeId + ": PCAP_ACK:NOSD", true);
    return;
  }

  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    Serial.println("[MESH] Radio busy, rejecting PCAP_START");
    sendToSerial1(nodeId + ": PCAP_ACK:BUSY", true);
    return;
  }

  setPcapConfig(radio, band, channels, 250, false);
  stopRequested = false;
  scanning = true;
  if (ahCreateTask(pcapCaptureTask, "pcap", 8192,
                   reinterpret_cast<void*>(static_cast<intptr_t>(secs)), 1, &workerTaskHandle, 1) != pdPASS) {
    scanning = false;
    workerTaskHandle = nullptr;
    scanSetCountdown(0, false);
    Serial.println("[SCAN] task create failed: pcap");
    sendToSerial1(nodeId + ": PCAP_ACK:FAILED", true);
    return;
  }
  Serial.printf("[MESH] Started packet capture via mesh (%s, band %u, %ds)\n",
                radio == PCAP_RADIO_BLE ? "BLE" : "WiFi", band, secs);
  sendToSerial1(nodeId + ": PCAP_ACK:STARTED", true);
}

static void handleSdRepair(const String &command)
{
  String p = command.substring(10);
  p.trim();
  p.toUpperCase();
  if (p == "ON" || p == "OFF") {
    setSdAutoRepair(p == "ON");
    saveConfiguration();
  } else if (p == "NOW") {
    const bool ok = sdRepairNow("mesh");
    sendToSerial1(getNodeId() + ": SD_REPAIR_ACK:" + (ok ? "REPAIRED" : "FAILED"), true);
    return;
  }
  sendToSerial1(getNodeId() + ": SD_REPAIR_ACK:" + String(sdAutoRepair ? "ON" : "OFF"), true);
}

static void handlePcapLimits(const String &command)
{
  String p = command.substring(12);
  p.trim();
  if (p.length()) {
    const uint32_t mb = (uint32_t)p.toInt();
    if (mb < 8 || mb > 300) {
      sendToSerial1(getNodeId() + ": PCAP_LIMITS_ACK:INVALID", true);
      return;
    }
    setPcapMaxFileMB(mb);
    saveConfiguration();
  }
  sendToSerial1(getNodeId() + ": PCAP_LIMITS_ACK:MAXFILE=" + String(getPcapMaxFileMB()) + "MB", true);
}

static void handlePcapStop(const String &command)
{
  (void)command;
  stopAllScans();
  Serial.println("[MESH] Packet capture stop received via mesh");
  sendToSerial1(nodeId + ": PCAP_STOP_ACK:OK", true);
}

static void handleDeviceScanStart(const String &command)
{
  String params = command.substring(18);
  int mode = -1;
  int secs = 60;
  bool forever = false;
  bool captureProbes = false;
  String chans;

  int field = 0;
  int start = 0;
  while (start <= (int)params.length()) {
    int delim = params.indexOf(':', start);
    String tok = params.substring(start, delim > 0 ? delim : params.length());
    tok.trim();
    if (tok == "FOREVER") {
      forever = true;
    } else if (tok == "+PROBE") {
      captureProbes = true;
    } else if (tok.startsWith("CH") && tok.length() > 2) {
      chans = tok.substring(2);
    } else if (tok.length()) {
      if (field == 0) mode = parseRadioMode(tok);
      else if (field == 1) secs = tok.toInt();
    }
    field++;
    if (delim < 0) break;
    start = delim + 1;
  }

  if (secs < 0) secs = 0;
  if (secs > 86400) secs = 86400;

  if (mode >= 0 && mode <= 2)
  {
    if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
      Serial.println("[MESH] Radio busy, rejecting DEVICE_SCAN_START");
      sendToSerial1(nodeId + ": DEVICE_SCAN_ACK:BUSY", true);
    } else {
      g_sweepHopChannels = false;
      if (chans.length()) splitChannelsBegin(chans);
      currentScanMode = (ScanMode)mode;
      stopRequested = false;

      if (captureProbes) probeDetectionEnabled = true;

      scanning = true;
      if (ahCreateTask(snifferScanTask, "sniffer", 12288, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1, true) != pdPASS) {
          scanning = false;
          workerTaskHandle = nullptr;
          scanSetCountdown(0, false);
          if (captureProbes) { probeDetectionEnabled = false; releaseProbeQueue(); }
          Serial.println("[SCAN] task create failed: sniffer");
          sendToSerial1(nodeId + ": DEVICE_SCAN_ACK:FAILED", true);
          return;
      }
      Serial.printf("[MESH] Started device scan via mesh command (%s%s)\n",
                    forever ? "forever" : (String(secs) + "s").c_str(),
                    captureProbes ? ", +probe" : "");
      sendToSerial1(nodeId + ": DEVICE_SCAN_ACK:STARTED", true);
    }
  }
  else sendToSerial1(nodeId + ": DEVICE_SCAN_ACK:INVALID", true);
}

static void handleDroneStart(const String &command)
{
  String params = command.substring(12);
  int secs = params.toInt();
  bool forever = false;

  int colonPos = params.indexOf(':');
  if (colonPos > 0)
  {
    secs = params.substring(0, colonPos).toInt();
    if (params.substring(colonPos + 1) == "FOREVER")
    {
      forever = true;
    }
  }

  if (secs < 0) secs = 0;
  if (secs > 86400) secs = 86400;

  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    Serial.println("[MESH] Radio busy, rejecting DRONE_START");
    sendToSerial1(nodeId + ": DRONE_ACK:BUSY", true);
  } else {
    currentScanMode = SCAN_BOTH;
    stopRequested = false;
    scanning = true;
    if (ahCreateTask(droneDetectorTask, "drone", 12288, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1, true) != pdPASS) {
        scanning = false;
        workerTaskHandle = nullptr;
        scanSetCountdown(0, false);
        Serial.println("[SCAN] task create failed: drone");
        sendToSerial1(nodeId + ": DRONE_ACK:FAILED", true);
        return;
    }
    Serial.printf("[MESH] Started drone detection via mesh command (%ds)\n", secs);
    sendToSerial1(nodeId + ": DRONE_ACK:STARTED", true);
  }
}


static void handleCsiMotionStart(const String &command)
{
  String params = command.substring(17);
  int secs = 0;
  bool forever = false, telem = false, raw = false;
  uint8_t ch = 0;
  uint32_t solicitMs = 0;
  int idx = 0;

  while (params.length() > 0) {
    int colon = params.indexOf(':');
    String tok = (colon < 0) ? params : params.substring(0, colon);
    if (idx == 0) secs = tok.toInt();
    else if (tok == "FOREVER") forever = true;
    else if (tok == "TELEM") telem = true;
    else if (tok == "RAW") raw = true;
    else if (tok.startsWith("SOLICIT")) solicitMs = (uint32_t)tok.substring(7).toInt();
    else if (tok.startsWith("GAP")) csiMeshGapS.store((uint32_t)constrain(tok.substring(3).toInt(), 0, 3600));
    else if (tok == "MGMTONLY") csiMgmtOnly.store(1);
    else if (tok == "MGMTDATA") csiMgmtOnly.store(0);
    else if (tok == "LISTEN_ONLY") setCsiNoTx(true);
    else if (tok == "ALLOW_TRANSMIT") setCsiNoTx(false);
    else if (tok.startsWith("CH")) ch = (uint8_t)tok.substring(2).toInt();
    if (colon < 0) break;
    params = params.substring(colon + 1);
    idx++;
  }

  if (secs < 0) secs = 0;
  if (secs > 86400) secs = 86400;
  if (ch > 14) ch = 0;

  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    Serial.println("[MESH] Radio busy, rejecting CSI_MOTION_START");
    sendToSerial1(getNodeId() + ": CSI_ACK:BUSY", true);
    return;
  }

  if (solicitMs && solicitMs < 10) solicitMs = 10;
  if (solicitMs > 1000) solicitMs = 1000;
  csiSolicitMs.store(solicitMs);
  setCsiConfig(ch, (float)csiThresholdMilli.load() / 1000.0f, csiHoldMs.load(),
               csiConsecNeeded.load(), raw, telem);

  stopRequested = false;
  scanning = true;
  if (ahCreateTask(csiMotionTask, "csi", 12288,
                   reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1) != pdPASS) {
    scanning = false;
    workerTaskHandle = nullptr;
    scanSetCountdown(0, false);
    Serial.println("[SCAN] task create failed: csi");
    sendToSerial1(getNodeId() + ": CSI_ACK:FAILED", true);
    return;
  }
  Serial.printf("[MESH] Started CSI motion detection (%ds, ch%u, telem=%d raw=%d)\n",
                secs, ch, telem ? 1 : 0, raw ? 1 : 0);
  sendToSerial1(getNodeId() + ": CSI_ACK:STARTED", true);
}

static void handleCsiStatus()
{
  String r = getCsiResults();
  Serial.println(r);
  sendToSerial1(getNodeId() + ": CSI_STATUS_LEN:" + String(r.length()), true);
}

static void handleMeshTxCancel()
{
  if (!meshTxPending()) {
    sendToSerial1(getNodeId() + ": MESH_TX_CANCEL_ACK:EMPTY", true);
    return;
  }
  stopMeshDrain.store(true);
  Serial.println("[MESH] TX queue cancel requested, scan left running");
}

static void handleCsiRecal()
{
  csiClearCalibration();
  sendToSerial1(getNodeId() + ": CSI_RECAL_ACK:OK", true);
}

static void handleCsiJson()
{
  String j = getCsiJson();
  Serial.println(j);
  sendToSerial1(getNodeId() + ": CSI_JSON_LEN:" + String(j.length()), true);
}

static void handleCsiExclude(const String &command)
{
  String p = command.substring(12);
  p.trim();
  if (p.equalsIgnoreCase("NONE") || p.length() == 0) {
    csiExcludeMac.store(0);
    sendToSerial1(getNodeId() + ": CSI_EXCLUDE_ACK:NONE", true);
    return;
  }
  uint8_t m[6];
  if (!parseMac6(p, m)) {
    sendToSerial1(getNodeId() + ": CSI_EXCLUDE_ACK:INVALID", true);
    return;
  }
  uint64_t v = 0;
  for (int i = 0; i < 6; i++) v = (v << 8) | m[i];
  csiExcludeMac.store(v);
  sendToSerial1(getNodeId() + ": CSI_EXCLUDE_ACK:" + p + " (matches the first five bytes)", true);
}

static void handleCsiCfg(const String &command)
{
  String params = command.substring(8);
  float thr = (float)csiThresholdMilli.load() / 1000.0f;
  uint32_t hold = csiHoldMs.load();
  uint32_t consec = csiConsecNeeded.load();
  uint8_t ch = csiPinnedChannel.load();
  bool telemetry = csiTelemetry.load();
  uint32_t dwell = csiAreaDutyMinS.load();
  uint32_t radios = csiAreaRadiosNeeded.load();
  bool areaGiven = false;
  int idx = 0;

  while (params.length() > 0) {
    int colon = params.indexOf(':');
    String tok = (colon < 0) ? params : params.substring(0, colon);
    if (tok.length() > 0) {
      if (tok.startsWith("SENSITIVITY=")) {
        const String v = tok.substring(12);
        if (v == "LOW") { thr = 0.070f; dwell = 8; radios = 2; areaGiven = true; }
        else if (v == "MEDIUM" || v == "MED") { thr = 0.070f; dwell = 8; radios = 1; areaGiven = true; }
        else if (v == "HIGH") { thr = 0.056f; dwell = 4; radios = 1; areaGiven = true; }
        else thr = v.toFloat();
      }
      else if (tok.startsWith("MIN_MOTION=")) { dwell = (uint32_t)tok.substring(11).toInt(); areaGiven = true; }
      else if (tok.startsWith("CLEAR_AFTER=")) hold = (uint32_t)tok.substring(12).toInt() * 1000UL;
      else if (tok.startsWith("SPOTS=")) { radios = (uint32_t)tok.substring(6).toInt(); areaGiven = true; }
      else if (tok.startsWith("BROADCAST=")) {
        const String v = tok.substring(10);
        setCsiNoTx(v == "OFF" || v == "NO" || v == "0");
      }
      else if (tok.startsWith("REQUIRE_CE=")) {
        const String v = tok.substring(11);
        csiRequireCeVld.store(v == "ON" || v == "YES" || v == "1");
      }
      else if (tok.startsWith("CH=")) ch = (uint8_t)tok.substring(3).toInt();
      else if (tok.startsWith("ALLOW_RANDOM=")) {
        const String v = tok.substring(13);
        csiAllowRandom.store((v == "ON" || v == "YES" || v == "1") ? 1 : 0);
        prefs.putUInt("csiRnd", csiAllowRandom.load());
      }
      else if (idx == 0) thr = tok.toFloat();
      else if (idx == 1) hold = (uint32_t)tok.toInt();
      else if (idx == 2) consec = (uint32_t)tok.toInt();
      else if (idx == 3) ch = (uint8_t)tok.toInt();
      else if (idx == 4) telemetry = tok.toInt() != 0;
    }
    if (colon < 0) break;
    params = params.substring(colon + 1);
    idx++;
  }

  if ((thr != 0.0f && (thr < 0.005f || thr > 20.0f)) || hold < 500 || hold > 120000 ||
      consec < 1 || consec > 50 || ch > 14 ||
      dwell < 2 || dwell > 60 || radios < 1 || radios > 12) {
    sendToSerial1(getNodeId() + ": CSI_CFG_ACK:INVALID", true);
    return;
  }

  setCsiConfig(ch, thr, hold, consec, csiRawDump.load(), telemetry);
  if (areaGiven) setCsiAreaConfig(dwell, radios);
  const float shownThr = (thr > 0.0f) ? thr : CSI_SIG_ETA;
  sendToSerial1(getNodeId() + ": CSI_CFG_ACK:SENSITIVITY=" + String(shownThr, 3) +
                " MIN_MOTION=" + String(dwell) + "s CLEAR_AFTER=" + String(hold / 1000) +
                "s SPOTS=" + String(radios) + " CH=" + String(ch) +
                " BROADCAST=" + String(csiNoTx.load() ? "OFF" : "ON") +
                " REQUIRE_CE=" + String(csiRequireCeVld.load() ? "ON" : "OFF") +
                " ALLOW_RANDOM=" + String(csiAllowRandom.load() ? "ON" : "OFF"), true);
}

static void handleDeauthStart(const String &command)
{
  String params = command.substring(13);
  int secs = params.toInt();
  bool forever = false;

  int colonPos = params.indexOf(':');
  if (colonPos > 0)
  {
    secs = params.substring(0, colonPos).toInt();
    if (params.substring(colonPos + 1) == "FOREVER")
    {
      forever = true;
    }
  }

  if (secs < 0) secs = 0;
  if (secs > 86400) secs = 86400;

  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    Serial.println("[MESH] Radio busy, rejecting DEAUTH_START");
    sendToSerial1(nodeId + ": DEAUTH_ACK:BUSY", true);
  } else {
    stopRequested = false;
    scanning = true;
    if (ahCreateTask(blueTeamTask, "blueteam", 12288, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &blueTeamTaskHandle, 1, true) != pdPASS) {
        scanning = false;
        blueTeamTaskHandle = nullptr;
        scanSetCountdown(0, false);
        Serial.println("[SCAN] task create failed: blueteam");
        sendToSerial1(nodeId + ": DEAUTH_ACK:FAILED", true);
        return;
    }
    Serial.printf("[MESH] Started deauth detection via mesh command (%ds)\n", secs);
    sendToSerial1(nodeId + ": DEAUTH_ACK:STARTED", true);
  }
}

static void handleRandomizationStart(const String &command)
{
  String params = command.substring(20);
  int modeDelim = params.indexOf(':');
  int mode = parseRadioMode(params.substring(0, modeDelim > 0 ? modeDelim : params.length()));
  int secs = 60;
  bool forever = false;

  if (modeDelim > 0)
  {
    int secsDelim = params.indexOf(':', modeDelim + 1);
    secs = params.substring(modeDelim + 1, secsDelim > 0 ? secsDelim : params.length()).toInt();
    if (secsDelim > 0 && params.substring(secsDelim + 1) == "FOREVER")
    {
      forever = true;
    }
  }

  if (secs < 0) secs = 0;
  if (secs > 86400) secs = 86400;

  if (mode >= 0 && mode <= 2)
  {
    if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
      Serial.println("[MESH] Radio busy, rejecting RANDOMIZATION_START");
      sendToSerial1(nodeId + ": RANDOMIZATION_ACK:BUSY", true);
    } else {
      currentScanMode = (ScanMode)mode;
      stopRequested = false;
      scanning = true;
      if (ahCreateTask(randomizationDetectionTask, "randdetect", 8192, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1, true) != pdPASS) {
          scanning = false;
          workerTaskHandle = nullptr;
          scanSetCountdown(0, false);
          Serial.println("[SCAN] task create failed: randdetect");
          sendToSerial1(nodeId + ": RANDOMIZATION_ACK:FAILED", true);
          return;
      }
      Serial.printf("[MESH] Started randomization detection via mesh command (%ds)\n", secs);
      sendToSerial1(nodeId + ": RANDOMIZATION_ACK:STARTED", true);
    }
  }
  else sendToSerial1(nodeId + ": RANDOMIZATION_ACK:INVALID", true);
}

static void handleProbeStart(const String &command)
{
  // Format: PROBE_START:<mode>:<secs>[:FOREVER][:+ALL]
  // Flags after secs are order-independent.
  int fieldIdx = 0;
  int mode = -1;
  int secs = 60;
  bool forever = false;
  bool broadcastAll = false;

  // Split on ':' starting after "PROBE_START:"
  int pos = 12;
  while (pos < (int)command.length()) {
    int sep = command.indexOf(':', pos);
    String field = (sep >= 0) ? command.substring(pos, sep) : command.substring(pos);
    field.trim();

    if (fieldIdx == 0) {
      mode = parseRadioMode(field);
    } else if (fieldIdx == 1) {
      secs = field.toInt();
    } else {
      String upper = field;
      upper.toUpperCase();
      if (upper == "FOREVER") forever = true;
      else if (upper == "+ALL") broadcastAll = true;
    }
    fieldIdx++;
    if (sep < 0) break;
    pos = sep + 1;
  }

  if (secs < 1 && !forever) secs = 1;
  if (secs > 86400) secs = 86400;

  if (mode < 0 || mode > 2) {
    sendToSerial1(nodeId + ": PROBE_ACK:INVALID", true);
    return;
  }

  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    Serial.println("[MESH] Radio busy, rejecting PROBE_START");
    sendToSerial1(nodeId + ": PROBE_ACK:BUSY", true);
  } else {
    currentScanMode = static_cast<ScanMode>(mode);
    stopRequested = false;
    scanning = true;
    probeBroadcastAll.store(broadcastAll, std::memory_order_relaxed);
    if (ahCreateTask(probeDetectionTask, "probedet", 8192, reinterpret_cast<void*>(static_cast<intptr_t>(forever ? 0 : secs)), 1, &workerTaskHandle, 1, true) != pdPASS) {
        scanning = false;
        workerTaskHandle = nullptr;
        scanSetCountdown(0, false);
        Serial.println("[SCAN] task create failed: probedet");
        sendToSerial1(nodeId + ": PROBE_ACK:FAILED", true);
        return;
    }
    Serial.printf("[MESH] Started probe detection via mesh (%ds, all=%d)\n", secs, broadcastAll);
    sendToSerial1(nodeId + ": PROBE_ACK:STARTED", true);
  }
}

static void handleProbeStop(const String &command)
{
  stopAllScans(false);
  Serial.println("[MESH] Probe stop command received via mesh");
  sendToSerial1(nodeId + ": PROBE_ACK:STOPPED", true);
}

static void handleProbeHit(const String &command)
{
  // Received a PROBE_HIT from another node — log it to terminal
  // Full message format: "PROBE_HIT AA:BB:CC:DD:EE:FF Apple RSSI=-42 CH=6 SSID=\"HomeNet\""
  String payload = command.substring(10);
  Serial.printf("[MESH] PROBE_HIT received: %s\n", payload.c_str());
}

static void handleStop(const String &command)
{
  attack_responseCancel();
  stopAllScans();
  Serial.println("[MESH] Stop command received via mesh");
  sendToSerial1(nodeId + ": STOP_ACK:OK", true);
}

static void handleStatus(const String &command)
{
  float esp_temp = temperatureRead();
  String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" : (currentScanMode == SCAN_BLE) ? "BLE"
                                                                                            : "WiFi+BLE";
  uint32_t uptime_secs = millis() / 1000;
  uint32_t uptime_mins = uptime_secs / 60;
  uint32_t uptime_hours = uptime_mins / 60;
  char status_msg[MAX_MESH_SIZE];
  int written = snprintf(status_msg, sizeof(status_msg),
                      "%s: STATUS: Mode:%s Scan:%s Hits:%d Temp:%.1fC Up:%02d:%02d:%02d Rst:%s",
                      nodeId.c_str(),
                      modeStr.c_str(),
                      scanStateText(),
                      totalHits.load(),
                      esp_temp,
                      (int)uptime_hours, (int)(uptime_mins % 60), (int)(uptime_secs % 60),
                      getResetReasonText());
  if (campaignName()[0] && written > 0 && written < (int)sizeof(status_msg) - 1)
  {
    int n = snprintf(status_msg + written, sizeof(status_msg) - written, " Camp:%s", campaignName());
    if (n > 0) written = min(written + n, (int)sizeof(status_msg) - 1);
  }
  if (gpsValid && written > 0 && written <= sizeof(status_msg) - 1)
  {
      float hdop = gps.hdop.isValid() ? gps.hdop.hdop() : 99.9;
      snprintf(status_msg + written, sizeof(status_msg) - written,
              " GPS:%.6f,%.6f HDOP=%.1f",
              gpsLat, gpsLon, hdop);
  }
  sendToSerial1(String(status_msg), true);
}

static void handleSummary(const String &command)
{
  (void)command;
  String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" : (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";
  uint32_t up = millis() / 1000;
  char buf[MAX_MESH_SIZE];
  int n = snprintf(buf, sizeof(buf), "%s: SUMMARY: Mode:%s Scan:%s Dev:%u Tgt:%u Hits:%d",
                   nodeId.c_str(), modeStr.c_str(), scanStateText(),
                   (unsigned)getDeviceDBSize(), (unsigned)getTargetCount(), totalHits.load());
  if (n > 0 && n < (int)sizeof(buf)) n += snprintf(buf + n, sizeof(buf) - n, " Inc:%u", (unsigned)detect_incidentCount());
  if (n > 0 && n < (int)sizeof(buf) && campaignName()[0])
    n += snprintf(buf + n, sizeof(buf) - n, " Camp:%s", campaignName());
  if (n > 0 && n < (int)sizeof(buf) && g_sdRecordsNotSaved.load())
    n += snprintf(buf + n, sizeof(buf) - n, " NotSaved:%u", (unsigned)g_sdRecordsNotSaved.load());
  if (n > 0 && n < (int)sizeof(buf))
    snprintf(buf + n, sizeof(buf) - n, " Up:%02u:%02u:%02u", (unsigned)(up / 3600), (unsigned)(up / 60 % 60), (unsigned)(up % 60));
  sendToSerial1(String(buf), true);
}

static void handleSentinelOn(const String &command)
{
  (void)command;
  sentinel_setUserEnabled(true);
  sendToSerial1(nodeId + ": SENTINEL_ACK:ON run=" + String(sentinel_isRunning() ? 1 : 0), true);
}

static void handleSentinelOff(const String &command)
{
  (void)command;
  sentinel_setUserEnabled(false);
  sendToSerial1(nodeId + ": SENTINEL_ACK:OFF", true);
}

static void handleSentinelStatus(const String &command)
{
  (void)command;
  sendToSerial1(nodeId + ": SENTINEL_STATUS: en=" + String(sentinel_isUserChoiceOn() ? 1 : 0) +
                " run=" + String(sentinel_isRunning() ? 1 : 0), true);
}

static void handleSentinelMode(const String &command)
{
  String v = command.substring(strlen("SENTINEL_MODE:"));
  v.trim();
  bool scan = v.equalsIgnoreCase("scan");
  if (!scan && !v.equalsIgnoreCase("defend")) {
    sendToSerial1(nodeId + ": SENTINEL_MODE_ACK:FAIL", true);
    return;
  }
  bool ok = detect_setConfigFromJson(String("{\"sentinel_scan\":") + (scan ? "true" : "false") + "}");
  if (ok) detect_persistTunables();
  sendToSerial1(nodeId + ": SENTINEL_MODE_ACK:" + (ok ? (scan ? "scan" : "defend") : "FAIL"), true);
}

static void handleSentinelBoot(const String &command)
{
  String v = command.substring(strlen("SENTINEL_BOOT:"));
  v.trim();
  bool on = (v.toInt() != 0) || v.equalsIgnoreCase("on");
  Preferences p;
  if (p.begin("antihunter", false)) { p.putBool("sentBoot", on); p.end(); }
  saveConfiguration();
  sendToSerial1(nodeId + ": SENTINEL_BOOT_ACK:" + (on ? "on" : "off"), true);
}

// Threat-scenario detector groups — keys mirror the full webui DET_GROUPS.
// deauth/beacon/auth detectors are unconditional (no toggle) and not grouped.
static const char *groupMembers(const String &name)
{
  if (name == "dos")                         return "sae,assoc_sleep";
  if (name == "rogue" || name == "rogue_ap") return "eviltwin,owe,karma";
  if (name == "recon")                       return "pmkid,probe_flood,hshk,pwna";
  if (name == "physical" || name == "phys")  return "frag,tsf,jam,jam_baseline";
  if (name == "mesh")                        return "mesh_guard";
  if (name == "devices")                     return "meshradio";
  if (name == "all")                         return "eviltwin,sae,assoc_sleep,owe,karma,pmkid,probe_flood,hshk,frag,tsf,jam,jam_baseline,mesh_guard,pwna,meshradio";
  return nullptr;
}

static void handleGroup(const String &command)
{
  int c1 = command.indexOf(':');
  int c2 = command.indexOf(':', c1 + 1);
  if (c1 < 0 || c2 < 0) { sendToSerial1(nodeId + ": GROUP_ACK:FAIL:syntax", true); return; }
  String name = command.substring(c1 + 1, c2); name.trim(); name.toLowerCase();
  String act = command.substring(c2 + 1); act.trim(); act.toLowerCase();
  bool on = (act == "on" || act == "1" || act == "true");
  bool off = (act == "off" || act == "0" || act == "false");
  if (!on && !off) { sendToSerial1(nodeId + ": GROUP_ACK:FAIL:onoff", true); return; }
  const char *members = groupMembers(name);
  if (!members) { sendToSerial1(nodeId + ": GROUP_ACK:FAIL:unknown_group", true); return; }

  String json = "{"; bool first = true;
  String m = members; int start = 0;
  while (start <= (int)m.length()) {
    int comma = m.indexOf(',', start);
    String key = (comma < 0) ? m.substring(start) : m.substring(start, comma);
    key.trim();
    if (key.length()) { if (!first) json += ","; json += "\"" + key + "\":" + (on ? "true" : "false"); first = false; }
    if (comma < 0) break;
    start = comma + 1;
  }
  json += "}";

  bool ok = detect_setConfigFromJson(json);
  if (ok) detect_persistTunables();
  sendToSerial1(nodeId + ": GROUP_ACK:" + (ok ? "OK:" : "FAIL:") + name + ":" + (on ? "on" : "off"), true);
}

static void handleDetectCfg(const String &command)
{
  String json = command.substring(strlen("DETECT_CFG:"));
  json.trim();
  bool ok = detect_setConfigFromJson(json);
  if (ok) detect_persistTunables();
  sendToSerial1(nodeId + ": DETECT_CFG_ACK:" + (ok ? "OK" : "FAIL"), true);
}

static void handleDetectCfgGet(const String &command)
{
  (void)command;
  String cfg = detect_getConfigJson();
  Serial.println("[DETECT] config: " + cfg);
  sendToSerial1(nodeId + ": DETECT_CFG_LEN:" + String(cfg.length()) + " (see serial)", true);
}

static void handleIncidents(const String &command)
{
  size_t n = 20;
  int c = command.indexOf(':');
  if (c >= 0) { long v = command.substring(c + 1).toInt(); if (v > 0 && v <= 200) n = (size_t)v; }
  String inc = detect_getIncidentsJson(n);
  Serial.println("[DETECT] incidents: " + inc);
  sendToSerial1(nodeId + ": INCIDENTS_LEN:" + String(inc.length()) + " (see serial)", true);
}

static void handleIncidentsClear(const String &command)
{
  (void)command;
  detect_clearIncidents();
  sendToSerial1(nodeId + ": INCIDENTS_CLEAR_ACK:OK", true);
}

static void handleDetectClear()
{
  detect_clearAll();
  sendToSerial1(nodeId + ": DETECT_CLEAR_ACK:OK", true);
}

static void sendKnownRadioAck(int n)
{
  String s = n >= 0 ? "OK:" + String(n) : n == -2 ? String("FAILED:FULL") : String("INVALID");
  sendToSerial1(nodeId + ": RADIO_KNOWN_ACK:" + s, true);
}

static void handleRadioKnownAdd(const String &command)
{
  String rest = command.substring(strlen("RADIO_KNOWN_ADD:"));
  int n = -1;
  if (rest.length() >= 19 && rest[17] == ':') {
    String tail = rest.substring(18);
    int c = tail.indexOf(':');
    n = knownradio_add(rest.substring(0, 17), c < 0 ? tail : tail.substring(0, c),
                       c < 0 ? String("") : tail.substring(c + 1));
  }
  sendKnownRadioAck(n);
}

static void handleRadioKnownDel(const String &command)
{
  sendKnownRadioAck(knownradio_del(command.substring(strlen("RADIO_KNOWN_DEL:"))));
}

static String detectArg(const String &command)
{
  int c = command.indexOf(':');
  String a = c >= 0 ? command.substring(c + 1) : String("");
  a.trim();
  return a;
}

static void handleDetectCounts(const String &command)
{
  (void)command;
  sendToSerial1(nodeId + ": DETECT_COUNTS: karmaCand=" + String(karma_candidateCount()) +
                " karmaConf=" + String(karma_confirmedCount()) +
                " pwna=" + String(pwnagotchi_count()) +
                " meshradio=" + String(meshradio_count()) +
                " tsf=" + String(tsf_count()) +
                " pg=" + String(pg_size()) +
                " tof=" + String(tof_peerCount()) +
                " hunts=" + String(attacker_huntCount()) +
                " hshk=" + String(hshk_count()) +
                " peers=" + String(detect_meshPeerCount()) +
                " arPending=" + String(attack_responsePending()), true);
}

static void handlePcapAuto(const String &command)
{
  const String a = detectArg(command);
  const int comma = a.indexOf(',');
  if (a.length()) {
    if (comma <= 0) {
      sendToSerial1(nodeId + ": PCAP_AUTO_ACK:INVALID", true);
      return;
    }
    setPcapAutoLimits((uint32_t)a.substring(0, comma).toInt(), (uint32_t)a.substring(comma + 1).toInt());
  }
  sendToSerial1(nodeId + ": PCAP_AUTO_ACK:BUDGET=" + String(getPcapAutoBudgetMB()) +
                "MB FLOOR=" + String(getPcapFreeFloorMB()) + "MB", true);
}

static void handleVibrationStatus(const String &command)
{
  (void)command;
  char buf[64];
  if (lastVibrationTime > 0) {
    snprintf(buf, sizeof(buf), "%s Last:%lus",
             vibrationEnabled ? "ENABLED" : "DISABLED",
             (millis() - lastVibrationTime) / 1000);
  } else {
    snprintf(buf, sizeof(buf), "%s Last:never",
             vibrationEnabled ? "ENABLED" : "DISABLED");
  }
  sendToSerial1(nodeId + ": VIBRATION_STATUS: " + buf, true);
}

static void setVibrationEnabled(bool enabled)
{
  vibrationEnabled = enabled;
  prefs.putBool("vibEnabled", enabled);
  saveConfiguration();
  Serial.printf("[VIB] Vibration broadcasts %s\n", enabled ? "ENABLED" : "DISABLED");
  sendToSerial1(nodeId + (enabled ? ": VIBRATION_ON_ACK:OK" : ": VIBRATION_OFF_ACK:OK"), true);
}

static void handleVibrationOn(const String &command)
{
  (void)command;
  setVibrationEnabled(true);
}

static void handleVibrationOff(const String &command)
{
  (void)command;
  setVibrationEnabled(false);
}

static void handleVibScanSet(const String &command)
{
  String p = command.substring(12);
  int d1 = p.indexOf(':');
  int d2 = (d1 >= 0) ? p.indexOf(':', d1 + 1) : -1;
  int d3 = (d2 >= 0) ? p.indexOf(':', d2 + 1) : -1;
  int d4 = (d3 >= 0) ? p.indexOf(':', d3 + 1) : -1;
  if (d1 < 0 || d2 < 0) {
    sendToSerial1(nodeId + ": VIBSCAN_ACK:INVALID", true);
    return;
  }
  int en = p.substring(0, d1).toInt();
  int mode = scan_names::vibModeFromToken(p.substring(d1 + 1, d2).c_str());
  int dur = (d3 >= 0) ? p.substring(d2 + 1, d3).toInt() : p.substring(d2 + 1).toInt();
  int cd = (d3 >= 0) ? ((d4 >= 0) ? p.substring(d3 + 1, d4).toInt() : p.substring(d3 + 1).toInt()) : -1;
  if (d4 >= 0) vibAutoScanPreempt = (p.substring(d4 + 1).toInt() != 0);
  if (mode < 0 || mode > 8) {
    sendToSerial1(nodeId + ": VIBSCAN_ACK:INVALID_MODE", true);
    return;
  }
  if (mode == 8 && dur <= 0) {
    sendToSerial1(nodeId + ": VIBSCAN_ACK:INVALID", true);
    return;
  }
  if (dur < 0) dur = 0;
  if (dur > 65535) dur = 65535;
  vibAutoScanEnabled = (en != 0);
  vibAutoScanMode = (uint8_t)mode;
  vibAutoScanDuration = (uint16_t)dur;
  if (cd >= 0) {
    if (cd < 5) cd = 5;
    if (cd > 86400) cd = 86400;
    vibAutoScanCooldownMs = (uint32_t)cd * 1000UL;
  }
  lastSaveTime = 0;
  saveConfiguration();
  char buf[96];
  snprintf(buf, sizeof(buf), ": VIBSCAN_ACK:OK En:%d Mode:%u Dur:%us Cd:%us Pre:%d",
           vibAutoScanEnabled ? 1 : 0, vibAutoScanMode, vibAutoScanDuration,
           (unsigned)(vibAutoScanCooldownMs / 1000), vibAutoScanPreempt ? 1 : 0);
  sendToSerial1(nodeId + String(buf), true);
}

static void handleVibScanStatus(const String &command)
{
  (void)command;
  char buf[128];
  snprintf(buf, sizeof(buf), ": VIBSCAN_STATUS: En:%d Mode:%u Dur:%us Cd:%us Pre:%d",
           vibAutoScanEnabled ? 1 : 0, vibAutoScanMode, vibAutoScanDuration,
           (unsigned)(vibAutoScanCooldownMs / 1000), vibAutoScanPreempt ? 1 : 0);
  sendToSerial1(nodeId + String(buf), true);
}

static void handleAttackerTrilat(const String &command)
{
  String a = command.substring(16);
  a.trim();
  bool digits = a.length() > 0;
  for (size_t i = 0; i < a.length(); i++) {
    if (!isDigit(a[i])) { digits = false; break; }
  }
  bool en = (digits && a.toInt() != 0) || a.equalsIgnoreCase("on") || a.equalsIgnoreCase("true");
  bool off = (digits && a.toInt() == 0) || a.equalsIgnoreCase("off") || a.equalsIgnoreCase("false");
  if (!en && !off) {
    sendToSerial1(nodeId + ": ATTACKER_TRILAT_ACK:INVALID", true);
    return;
  }
  detect_setAttackerTrilat(en);
  sendToSerial1(nodeId + ": ATTACKER_TRILAT_ACK:" + (en ? "ON" : "OFF"), true);
}

static void handleAttackerTrilatStatus(const String &command)
{
  (void)command;
  sendToSerial1(nodeId + ": ATTACKER_TRILAT_STATUS: " + (detect_getAttackerTrilat() ? "ON" : "OFF"), true);
}

static bool triPendingCycleStart = false;
static uint32_t triPendingCycleStartMs = 0;
static uint32_t triPendingCycleStartAt = 0;

static void triStartParticipantScan()
{
  if (workerTaskHandle || blueTeamTaskHandle) {
    Serial.println("[TRIANGULATE] Radio busy, cannot start triangulation scan task");
    return;
  }
  scanning = true;
  Serial.printf("[TRIANGULATE] Starting participant scan task (duration=%us)\n", triangulationDuration);
  listScanTriMode = true;
  if (ahCreateTask(listScanTask, "triangulate", 8192,
                   reinterpret_cast<void*>(static_cast<intptr_t>(triangulationDuration)), 1, &workerTaskHandle, 1, true) != pdPASS) {
    scanning = false;
    workerTaskHandle = nullptr;
    scanSetCountdown(0, false);
    Serial.println("[SCAN] task create failed: triangulate");
  }
}

static void handleTriangulateStart(const String &command, const String &targetId)
{
  String params = command.substring(18);
  String myNodeId = getNodeId();

  // Check if this is a directed message to this specific node
  // Directed format: @NodeA TRIANGULATE_START:target:duration
  // Broadcast format: @ALL TRIANGULATE_START:target:duration:initiatorNodeId
  bool isDirectedToMe = !targetId.isEmpty() && targetId != "ALL" && targetId == myNodeId;

  if (isDirectedToMe) {
      // This node was directly commanded to start triangulation as initiator
      // Parse format: TRIANGULATE_START:target:duration[:rfEnv]
      // Note: target can be MAC (XX:XX:XX:XX:XX:XX) or identity (T-XXXX)

      String target;
      int duration;
      uint8_t rfEnv = RF_ENV_INDOOR;
      int targetEnd = 0;

      // Determine target length based on format
      if (params.startsWith("T-")) {
          // Identity format: T-XXXX:duration[:rfEnv]
          targetEnd = params.indexOf(':', 2);
          if (targetEnd < 0) {
              Serial.println("[TRIANGULATE] Invalid directed command format - no duration");
              return;
          }
      } else {
          // MAC format: XX:XX:XX:XX:XX:XX:duration[:rfEnv] (MAC is 17 chars)
          if (params.length() >= 17 && params.charAt(2) == ':' && params.charAt(5) == ':') {
              targetEnd = 17;
          } else {
              Serial.println("[TRIANGULATE] Invalid directed command format - bad MAC");
              return;
          }
      }

      target = params.substring(0, targetEnd);
      String remainder = params.substring(targetEnd + 1);  // After target:

      float wifiPwr = 1.0f;
      float blePwr = 1.0f;

      int envDelim = remainder.indexOf(':');
      if (envDelim > 0) {
          duration = remainder.substring(0, envDelim).toInt();
          String afterDuration = remainder.substring(envDelim + 1);

          int pwrDelim = afterDuration.indexOf(':');
          if (pwrDelim > 0) {
              rfEnv = afterDuration.substring(0, pwrDelim).toInt();
              String afterRfEnv = afterDuration.substring(pwrDelim + 1);

              int blePwrDelim = afterRfEnv.indexOf(':');
              if (blePwrDelim > 0) {
                  wifiPwr = afterRfEnv.substring(0, blePwrDelim).toFloat();
                  blePwr = afterRfEnv.substring(blePwrDelim + 1).toFloat();
              } else {
                  wifiPwr = afterRfEnv.toFloat();
              }
          } else {
              rfEnv = afterDuration.toInt();
          }

          if (rfEnv > RF_ENV_INDUSTRIAL) rfEnv = RF_ENV_INDOOR;
          if (wifiPwr < 0.1f || wifiPwr > 5.0f) wifiPwr = 1.0f;
          if (blePwr < 0.1f || blePwr > 5.0f) blePwr = 1.0f;
      } else {
          duration = remainder.toInt();
      }

      if (target.length() < 6 || duration <= 0) {
          Serial.printf("[TRIANGULATE] Invalid parameters - target='%s' duration=%d\n",
                       target.c_str(), duration);
          return;
      }

      uint8_t dMac[6];
      if (!target.startsWith("T-") && !parseMac6(target, dMac)) {
          Serial.printf("[TRIANGULATE] Invalid target MAC '%s' - ignoring directed command\n", target.c_str());
          return;
      }

      if (duration < 10) duration = 10;
      if (duration > 3600) duration = 3600;

      setRFEnvironment((RFEnvironment)rfEnv);

      distanceTuning.wifi_multiplier = wifiPwr;
      distanceTuning.ble_multiplier = blePwr;
      distanceTuning.enabled = (wifiPwr != 1.0f || blePwr != 1.0f);

      Serial.printf("[TRIANGULATE] Directed command received - becoming initiator for %s (%ds, rfEnv=%d)\n",
                   target.c_str(), duration, rfEnv);

      // Call startTriangulation which will set up as initiator and broadcast to mesh
      startTriangulation(target, duration);
      return;
  }

  // This is a broadcast message - process as participant (or ignore if we're the initiator)
  // Parse format: TRIANGULATE_START:target:duration[:initiatorNodeId]
  // Note: target can be a MAC (XX:XX:XX:XX:XX:XX with colons) or identity (T-XXXX)

  String target;
  int duration;
  String initiatorNodeId = "";
  int targetEnd = 0;

  // Determine target length based on format
  if (params.startsWith("T-")) {
      // Identity format: T-XXXX
      targetEnd = params.indexOf(':', 2);  // Find first colon after "T-"
      if (targetEnd < 0) targetEnd = params.length();
  } else {
      // Assume MAC format: XX:XX:XX:XX:XX:XX (17 characters)
      // MAC has 5 colons, so we need to skip them and find the 6th colon
      if (params.length() >= 17 && params.charAt(2) == ':' && params.charAt(5) == ':') {
          targetEnd = 17;
      } else {
          // Fallback: try to find first non-MAC colon
          int colonCount = 0;
          for (int i = 0; i < params.length(); i++) {
              if (params.charAt(i) == ':') {
                  colonCount++;
                  if (colonCount == 6) {  // 6th colon is the delimiter after MAC
                      targetEnd = i;
                      break;
                  }
              }
          }
          if (targetEnd == 0) {
              // Couldn't parse, try simple split on first colon
              targetEnd = params.indexOf(':');
          }
      }
  }

  target = params.substring(0, targetEnd);
  String remainder = params.substring(targetEnd + 1);

  int durationDelim = remainder.indexOf(':');
  uint8_t rfEnv = RF_ENV_INDOOR;
  float wifiPwr = 1.0f;
  float blePwr = 1.0f;

  if (durationDelim > 0) {
      duration = remainder.substring(0, durationDelim).toInt();
      String afterDuration = remainder.substring(durationDelim + 1);

      int initiatorDelim = afterDuration.indexOf(':');
      if (initiatorDelim > 0) {
          initiatorNodeId = afterDuration.substring(0, initiatorDelim);
          String afterInitiator = afterDuration.substring(initiatorDelim + 1);

          int envDelim = afterInitiator.indexOf(':');
          if (envDelim > 0) {
              rfEnv = afterInitiator.substring(0, envDelim).toInt();
              String afterEnv = afterInitiator.substring(envDelim + 1);

              int blePwrDelim = afterEnv.indexOf(':');
              if (blePwrDelim > 0) {
                  wifiPwr = afterEnv.substring(0, blePwrDelim).toFloat();
                  blePwr = afterEnv.substring(blePwrDelim + 1).toFloat();
              } else {
                  wifiPwr = afterEnv.toFloat();
              }
          } else {
              rfEnv = afterInitiator.toInt();
          }

          if (rfEnv > RF_ENV_INDUSTRIAL) rfEnv = RF_ENV_INDOOR;
          if (wifiPwr < 0.1f || wifiPwr > 5.0f) wifiPwr = 1.0f;
          if (blePwr < 0.1f || blePwr > 5.0f) blePwr = 1.0f;
      } else {
          initiatorNodeId = afterDuration;
      }
  } else {
      duration = remainder.toInt();
  }

  if (duration < 10) duration = 10;
  if (duration > 3600) duration = 3600;

  setRFEnvironment((RFEnvironment)rfEnv);

  distanceTuning.wifi_multiplier = wifiPwr;
  distanceTuning.ble_multiplier = blePwr;
  distanceTuning.enabled = (wifiPwr != 1.0f || blePwr != 1.0f);

  bool isIdentityId = target.startsWith("T-");
  uint8_t macBytes[6];

  if (!isIdentityId) {
      if (!parseMac6(target, macBytes)) {
          Serial.printf("[TRIANGULATE] Invalid MAC format: %s - ignoring command\n", target.c_str());
          return;
      }
  }

  if (workerTaskHandle) {
      stopRequested = true;
      // Wait for task to exit naturally - it sets workerTaskHandle = nullptr on exit
      uint32_t triStopWait = millis();
      while (workerTaskHandle && (millis() - triStopWait) < 5000) {
          vTaskDelay(pdMS_TO_TICKS(100));
      }
      if (workerTaskHandle) {
          Serial.println("[TRIANGULATE] Worker task did not stop in time, aborting start");
          sendToSerial1(nodeId + ": TRI_ACK:BUSY", true);
          return;
      }
  }

  if (isIdentityId) {
      strncpy(triangulationTargetIdentity, target.c_str(), sizeof(triangulationTargetIdentity) - 1);
      triangulationTargetIdentity[sizeof(triangulationTargetIdentity) - 1] = '\0';
      triangulationSetTarget(nullptr);
  } else {
      triangulationSetTarget(macBytes);
      memset(triangulationTargetIdentity, 0, sizeof(triangulationTargetIdentity));
  }

  // Determine if this node is the initiator (from broadcast)
  bool isInitiator = false;
  if (initiatorNodeId.length() > 0) {
      // Initiator explicitly specified in command
      isInitiator = (myNodeId == initiatorNodeId);
      Serial.printf("[TRIANGULATE] Broadcast received - Initiator: %s (I am %s: %s)\n",
                   initiatorNodeId.c_str(),
                   isInitiator ? "INITIATOR" : "participant",
                   myNodeId.c_str());
  } else {
      // Legacy behavior: no initiator in command means this is a participant
      Serial.printf("[TRIANGULATE] No initiator specified, acting as participant\n");
  }

  // If this node is the initiator, it already started via startTriangulation()
  // Don't re-process the broadcast command to avoid interference
  if (isInitiator) {
      Serial.println("[TRIANGULATE] Ignoring broadcast - already running as initiator");
      return;
  }

  // Participant node setup
  triangulationInitiator = false;
  { std::lock_guard<std::mutex> lock(triangulationMutex); triangulationNodes.clear(); }
  triangulationResetAccumulator();
  reportingSchedule.reset();
  triangulationClearLastResult();
  triangulationActive = true;
  triangulationStart = millis();
  triangulationDuration = duration;
  currentScanMode = SCAN_BOTH;
  stopRequested = false;

  Serial.printf("[TRIANGULATE] Participant node started scanning for %s (%ds)\n", target.c_str(), duration);

  // Stagger ACK responses to prevent simultaneous mesh traffic
  // Use node ID hash to generate unique delay (0-2000ms)
  uint32_t nodeHash = 0;
  for (size_t i = 0; i < nodeId.length(); i++) {
      nodeHash = nodeHash * 31 + nodeId.charAt(i);
  }
  uint32_t ackDelay = (nodeHash % 2000);  // 0-2000ms spread
  Serial.printf("[TRIANGULATE] Staggered ACK delay: %ums\n", ackDelay);
  vTaskDelay(pdMS_TO_TICKS(ackDelay));

  // Flush rate limiter to ensure ACK can be sent immediately
  rateLimiter.flush();

  // Send acknowledgment to coordinator
  sendToSerial1(nodeId + ": TRI_START_ACK", true);
  Serial.println("[TRIANGULATE] ACK sent to coordinator");

  if (triPendingCycleStart && (uint32_t)(millis() - triPendingCycleStartAt) < 120000) {
    triPendingCycleStart = false;
    reportingSchedule.addNode(nodeId);
    reportingSchedule.cycleStartMs = triPendingCycleStartMs;
    Serial.println("[TRIANGULATE] TRI_CYCLE_START already latched - starting scan now");
    triStartParticipantScan();
  } else {
    Serial.println("[TRIANGULATE] Waiting for TRI_CYCLE_START before scanning...");
  }
}

static void handleTriangulateStop(const String &command)
{
  Serial.println("[MESH] TRIANGULATE_STOP received");
  stopRequested = true;
  triPendingCycleStart = false;
  if (triangulationInitiator && !triangulationActive) triangulationAbortSetup();

  if (triangulationActive && !triangulationInitiator) {
      rateLimiter.flush();
      Serial.println("[MESH] Rate limiter flushed for final reports");

      String myNodeId = getNodeId();
      if (myNodeId.length() == 0) {
          myNodeId = "NODE_" + String((uint32_t)ESP.getEfuseMac(), HEX);
      }

      String macStr = triangulationTargetStr();
      bool sentReport = false;

      int wifiHitCount, bleHitCount;
      int8_t wifiAvgRssi = -128, bleAvgRssi = -128;
      float lat, lon, hdop;
      bool hasGPS;

      {
          std::lock_guard<std::mutex> lock(triAccumMutex);

          // Fix for dual-radio devices showing as two types
          if (triAccum.wifiHitCount > 0 && triAccum.bleHitCount > 0) {
              Serial.printf("[TRI-FINAL-MIXED] WARNING: Device %s has BOTH WiFi (%d) and BLE (%d) hits!\n",
                           macStr.c_str(), triAccum.wifiHitCount, triAccum.bleHitCount);

              if (triAccum.wifiHitCount >= triAccum.bleHitCount) {
                  Serial.printf("[TRI-FINAL-MIXED] Keeping WiFi, clearing BLE\n");
                  triAccum.bleHitCount = 0;
                  triAccum.bleRssiSum = 0.0f;
              } else {
                  Serial.printf("[TRI-FINAL-MIXED] Keeping BLE, clearing WiFi\n");
                  triAccum.wifiHitCount = 0;
                  triAccum.wifiRssiSum = 0.0f;
              }
          }

          wifiHitCount = triAccum.wifiHitCount;
          bleHitCount = triAccum.bleHitCount;
          if (wifiHitCount > 0) {
              wifiAvgRssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
          }
          if (bleHitCount > 0) {
              bleAvgRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
          }
          lat = triAccum.lat;
          lon = triAccum.lon;
          hdop = triAccum.hdop;
          hasGPS = triAccum.hasGPS;
      }

      if (wifiHitCount > 0) {
          String wifiMsg = myNodeId + ": T_D: " + macStr +
                          " RSSI:" + String(wifiAvgRssi) +
                          " Hits=" + String(wifiHitCount) +
                          " Type:WiFi";
          if (hasGPS) {
              wifiMsg += " GPS=" + String(lat, 6) + "," + String(lon, 6) +
                      " HDOP=" + String(hdop, 1);
          }
          sendToSerial1(wifiMsg, true);
          Serial.printf("[TRIANGULATE] Final WiFi report sent: %d hits, RSSI=%d\n",
                       wifiHitCount, wifiAvgRssi);
          sentReport = true;
      }

      if (bleHitCount > 0) {
          String bleMsg = myNodeId + ": T_D: " + macStr +
                          " RSSI:" + String(bleAvgRssi) +
                          " Hits=" + String(bleHitCount) +
                          " Type:BLE";
          if (hasGPS) {
              bleMsg += " GPS=" + String(lat, 6) + "," + String(lon, 6) +
                      " HDOP=" + String(hdop, 1);
          }
          sendToSerial1(bleMsg, true);
          Serial.printf("[TRIANGULATE] Final BLE report sent: %d hits, RSSI=%d\n",
                       bleHitCount, bleAvgRssi);
          sentReport = true;
      }

      // If no hits at all, still send a 0-hit report so initiator knows we're done
      if (!sentReport) {
          String noHitMsg = myNodeId + ": T_D: " + macStr +
                          " RSSI:-128" +
                          " Hits=0" +
                          " Type:WiFi";  // Default to WiFi type for 0-hit reports
          if (gpsValid) {
              noHitMsg += " GPS=" + String(gpsLat, 6) + "," + String(gpsLon, 6);
              if (gps.hdop.isValid()) {
                  noHitMsg += " HDOP=" + String(gps.hdop.hdop(), 1);
              }
          }
          sendToSerial1(noHitMsg, true);
          Serial.println("[TRIANGULATE] Final 0-hit report sent (no detections)");
      }

      markTriangulationStopFromMesh();
      triangulationActive = false;
      Serial.println("[TRIANGULATE] Child node marked inactive, scanner will exit");
  }

  sendToSerial1(nodeId + ": TRIANGULATE_STOP_ACK", true);
}

static void handleTriCycleStart(const String &command)
{
  // Format: TRI_CYCLE_START:timestamp:node1,node2,node3...
  String params = command.substring(16);
  int colonPos = params.indexOf(':');
  String myNodeId = getNodeId();
  if (myNodeId.length() == 0) myNodeId = nodeId;

  bool alreadyRinging = (reportingSchedule.cycleStartMs != 0 && triangulationActive);

  if (colonPos > 0) {
    uint32_t cycleStartMs = (uint32_t)strtoul(params.substring(0, colonPos).c_str(), nullptr, 10);
    String nodeListStr = params.substring(colonPos + 1);

    if (!alreadyRinging) reportingSchedule.reset();

    int startIdx = 0;
    int commaIdx = nodeListStr.indexOf(',');

    while (commaIdx >= 0) {
      String node = nodeListStr.substring(startIdx, commaIdx);
      node.trim();
      reportingSchedule.addNode(node);
      startIdx = commaIdx + 1;
      commaIdx = nodeListStr.indexOf(',', startIdx);
    }

    if (startIdx < nodeListStr.length()) {
      String node = nodeListStr.substring(startIdx);
      node.trim();
      reportingSchedule.addNode(node);
    }

    reportingSchedule.addNode(myNodeId);
    reportingSchedule.cycleStartMs = cycleStartMs;

    Serial.printf("[MESH] TRI_CYCLE_START received: %u ms, nodes: %s (+%s, ring=%u)\n",
                  cycleStartMs, nodeListStr.c_str(), myNodeId.c_str(),
                  (unsigned)reportingSchedule.nodeCount());
  } else {
    uint32_t cycleStartMs = (uint32_t)strtoul(params.c_str(), nullptr, 10);
    reportingSchedule.addNode(myNodeId);
    reportingSchedule.cycleStartMs = cycleStartMs;
    Serial.printf("[MESH] TRI_CYCLE_START received (legacy): %u ms\n", cycleStartMs);
  }

  if (triangulationInitiator) return;

  if (!triangulationActive) {
    triPendingCycleStart = true;
    triPendingCycleStartMs = reportingSchedule.cycleStartMs;
    triPendingCycleStartAt = millis();
    Serial.println("[TRIANGULATE] TRI_CYCLE_START arrived before START - latched");
    return;
  }

  if (workerTaskHandle) {
    Serial.println("[TRIANGULATE] Roster update applied, scan already running");
    return;
  }

  triPendingCycleStart = false;
  triStartParticipantScan();
}

static void handleTriangulateResults(const String &command)
{
  String finalMsg, completeMsg;
  if (!triangulationLastResult(finalMsg, completeMsg)) {
    sendToSerial1(nodeId + ": TRIANGULATE_RESULTS:NO_DATA", true);
    return;
  }
  sendToSerial1(nodeId + ": TRIANGULATE_RESULTS_START", true);
  if (finalMsg.length() > 0) sendToSerial1(finalMsg, true);
  if (completeMsg.length() > 0) sendToSerial1(completeMsg, true);
  sendToSerial1(nodeId + ": TRIANGULATE_RESULTS_END", true);
}

static bool spawnSecureErase(const String &reason)
{
  String* reasonPtr = new String(reason);
  if (xTaskCreate([](void* param) {
    String* rp = static_cast<String*>(param);
    delay(1000);
    bool success = executeSecureErase(*rp);
    Serial.println(success ? "Erase completed" : "Erase failed");
    sendToSerial1(getNodeId() + (success ? ": ERASE_ACK:COMPLETE" : ": ERASE_ACK:FAILED"), true);
    delete rp;
    g_eraseWipeBusy.store(false);
    vTaskDelete(NULL);
  }, "secure_erase", 8192, reasonPtr, 1, NULL) != pdPASS) {
    delete reasonPtr;
    g_eraseWipeBusy.store(false);
    return false;
  }
  return true;
}

static void handleEraseForce(const String &command)
{
  String credential = command.substring(12);
  if (validateEraseResponse(credential))
  {
    if (g_eraseWipeBusy.exchange(true)) {
      sendToSerial1(nodeId + ": ERASE_ACK:BUSY", true);
      return;
    }
    if (!spawnSecureErase("Force command")) sendToSerial1(nodeId + ": ERASE_ACK:FAILED", true);
  }
  else
  {
    sendToSerial1(nodeId + ": ERASE_ACK:DENIED", true);
  }
}

static bool meshEraseAuthorized(const String &credential)
{
  return validateEraseResponse(credential);
}

static void handleConfigErasePsk(const String &command)
{
  String body = command.substring(17);
  int lastColon = body.lastIndexOf(':');
  String key = (lastColon > 0) ? body.substring(0, lastColon) : "";
  String credential = (lastColon > 0) ? body.substring(lastColon + 1) : "";
  if (!erasePskValid(key)) {
    sendToSerial1(nodeId + ": CONFIG_ACK:ERASE_PSK:INVALID", true);
    return;
  }
  if (!validateEraseKeyChange(credential)) {
    sendToSerial1(nodeId + ": CONFIG_ACK:ERASE_PSK:DENIED", true);
    return;
  }
  setErasePSK(key);
  saveConfiguration();
  Serial.println("[ERASE] Erase key changed");
  sendToSerial1(nodeId + ": CONFIG_ACK:ERASE_PSK:SET", true);
}

static void handleEraseCancel(const String &command)
{
  String credential = (command.length() > 13 && command.charAt(12) == ':') ? command.substring(13) : "";
  if (!meshEraseAuthorized(credential)) {
    sendToSerial1(nodeId + ": ERASE_ACK:DENIED", true);
    return;
  }
  cancelTamperErase();
  sendToSerial1(nodeId + ": ERASE_ACK:CANCELED", true);
}

static void handleEraseRequest(const String &command)
{
  (void)command;
  static uint32_t s_lastEraseRequest = 0;
  if (s_lastEraseRequest != 0 && millis() - s_lastEraseRequest < 20000) {
    sendToSerial1(nodeId + ": ERASE_TOKEN:RATE_LIMITED", true);
    return;
  }
  s_lastEraseRequest = millis();
  tamperAuthToken = generateEraseToken();
  Serial.println("[ERASE] Challenge nonce issued (valid 300s)");
  sendToSerial1(nodeId + ": ERASE_TOKEN:" + tamperAuthToken + " Expires:300s", true);
  Serial.printf("[ERASE] Token provided - valid for 5 minutes\n");
}

static void handleFactoryReset(const String &command)
{
  String rest = command.substring(14);
  int colon = rest.indexOf(':');
  if (colon <= 0) {
    sendToSerial1(nodeId + ": FACTORY_RESET_ACK:BAD_FORMAT", true);
    return;
  }
  String tier = rest.substring(0, colon);
  String credential = rest.substring(colon + 1);
  if (erasePSK.length() == 0) {
    sendToSerial1(nodeId + ": FACTORY_RESET_ACK:DENIED_NO_PSK", true);
    return;
  }
  if (!validateEraseResponse(credential)) {
    sendToSerial1(nodeId + ": FACTORY_RESET_ACK:DENIED", true);
    return;
  }
  if (tier != "FULL" && tier != "CONFIG" && tier != "DATA") {
    sendToSerial1(nodeId + ": FACTORY_RESET_ACK:BAD_TIER", true);
    return;
  }
  if (g_eraseWipeBusy.exchange(true)) {
    sendToSerial1(nodeId + ": FACTORY_RESET_ACK:BUSY", true);
    return;
  }
  sendToSerial1(nodeId + ": FACTORY_RESET_ACK:" + tier + " - rebooting", true);
  String* tierPtr = new String(tier);
  if (xTaskCreate([](void* param) {
    String* tp = static_cast<String*>(param);
    String t = *tp;
    delete tp;
    delay(800);
    Serial.printf("[FACTORY] Mesh reset: %s\n", t.c_str());
    bool ok;
    if (t == "CONFIG")    ok = performConfigReset();
    else if (t == "DATA") ok = performDataReset();
    else                  ok = performSecureWipe();
    Serial.printf("[FACTORY] Reset %s %s - rebooting\n", t.c_str(), ok ? "OK" : "FAILED");
    sendToSerial1(nodeId + ": FACTORY_RESET_ACK:" + t + ":" + (ok ? "OK" : "FAILED"), true);
    delay(300);
    ESP.restart();
  }, "factory_reset", 8192, tierPtr, 1, NULL) != pdPASS) {
    delete tierPtr;
    g_eraseWipeBusy.store(false);
  }
}

static void handleAutoeraseEnable(const String &command)
{
  String body = command;
  int lastColon = body.lastIndexOf(':');
  String credential = (lastColon >= 16) ? body.substring(lastColon + 1) : "";
  if (!validateEraseResponse(credential)) {
    sendToSerial1(nodeId + ": AUTOERASE_ACK:DENIED", true);
    return;
  }
  body = body.substring(0, lastColon);
  if (body.length() > 16 && body.charAt(16) == ':') {
    // Parse parameters
    String params = body.substring(17);
    int idx1 = params.indexOf(':');
    int idx2 = params.indexOf(':', idx1 + 1);
    int idx3 = params.indexOf(':', idx2 + 1);
    int idx4 = params.indexOf(':', idx3 + 1);

    if (idx1 > 0 && idx2 > 0 && idx3 > 0 && idx4 > 0) {
      setupDelay = params.substring(0, idx1).toInt() * 1000;
      autoEraseDelay = params.substring(idx1 + 1, idx2).toInt() * 1000;
      vibrationsRequired = params.substring(idx2 + 1, idx3).toInt();
      detectionWindow = params.substring(idx3 + 1, idx4).toInt() * 1000;
      autoEraseCooldown = params.substring(idx4 + 1).toInt() * 1000;

      // Validate ranges
      if (setupDelay < 30000) setupDelay = 30000;
      if (setupDelay > 600000) setupDelay = 600000;
      if (autoEraseDelay < 10000) autoEraseDelay = 10000;
      if (autoEraseDelay > 300000) autoEraseDelay = 300000;
      if (vibrationsRequired < 2) vibrationsRequired = 2;
      if (vibrationsRequired > 5) vibrationsRequired = 5;
      if (detectionWindow < 10000) detectionWindow = 10000;
      if (detectionWindow > 60000) detectionWindow = 60000;
      if (autoEraseCooldown < 300000) autoEraseCooldown = 300000;
      if (autoEraseCooldown > 3600000) autoEraseCooldown = 3600000;
    }
  }

  autoEraseEnabled = true;
  inSetupMode = true;
  setupStartTime = millis();
  saveConfiguration();

  String response = nodeId + ": AUTOERASE_ACK:ENABLED Setup:" + String(setupDelay/1000) +
                    "s Erase:" + String(autoEraseDelay/1000) + "s Vibs:" + String(vibrationsRequired) +
                    " Window:" + String(detectionWindow/1000) + "s Cooldown:" + String(autoEraseCooldown/1000) + "s";
  sendToSerial1(response, true);
  Serial.printf("[AUTOERASE] Enabled - setup mode active for %us\n", setupDelay/1000);

  String setupModeAlert = nodeId + ": SETUP_MODE: Auto-erase activates in " + String(setupDelay/1000) + "s";
  sendToSerial1(setupModeAlert, false);
}

static void handleAutoeraseDisable(const String &command)
{
  String credential = (command.length() > 18 && command.charAt(17) == ':') ? command.substring(18) : "";
  if (!meshEraseAuthorized(credential)) {
    sendToSerial1(nodeId + ": AUTOERASE_ACK:DENIED", true);
    return;
  }
  autoEraseEnabled = false;
  inSetupMode = false;
  saveConfiguration();
  sendToSerial1(nodeId + ": AUTOERASE_ACK:DISABLED", true);
  Serial.println("[AUTOERASE] Disabled");
}

static void handleAutoeraseStatus(const String &command)
{
  updateSetupModeStatus();

  String status = nodeId + ": AUTOERASE_STATUS: ";
  status += "Enabled:" + String(autoEraseEnabled ? "YES" : "NO");

  if (autoEraseEnabled) {
    if (inSetupMode) {
      uint32_t timeLeft = (setupDelay - (millis() - setupStartTime)) / 1000;
      status += " SetupMode:ACTIVE Activates:" + String(timeLeft) + "s";
    } else {
      status += " SetupMode:COMPLETE";
    }

    if (tamperEraseActive) {
      uint32_t eraseTime = (autoEraseDelay - (millis() - tamperSequenceStart)) / 1000;
      status += " TamperActive:YES EraseIn:" + String(eraseTime) + "s";
    } else {
      status += " TamperActive:NO";
    }

    status += " Setup:" + String(setupDelay/1000) + "s";
    status += " Erase:" + String(autoEraseDelay/1000) + "s";
    status += " Vibs:" + String(vibrationsRequired);
    status += " Window:" + String(detectionWindow/1000) + "s";
    status += " Cooldown:" + String(autoEraseCooldown/1000) + "s";
  }

  sendToSerial1(status, true);
}

static void handleBatterySaverStart(const String &command)
{
  uint32_t intervalMinutes = 30;

  // Parse optional interval: BATTERY_SAVER_START:10 (for 10 minutes)
  if (command.length() > 19 && command.charAt(19) == ':') {
    intervalMinutes = command.substring(20).toInt();
    if (intervalMinutes < 1) intervalMinutes = 1;
    if (intervalMinutes > 30) intervalMinutes = 30;
  }

  uint32_t intervalMs = intervalMinutes * 60000;
  enterBatterySaver(intervalMs);
  sendToSerial1(nodeId + ": BATTERY_SAVER_ACK:STARTED Interval:" + String(intervalMinutes) + "min", true);
  Serial.printf("[MESH] Battery saver started with %u minute heartbeat\n", intervalMinutes);
}

static void handleBatterySaverStop(const String &command)
{
  exitBatterySaver();
  sendToSerial1(nodeId + ": BATTERY_SAVER_ACK:STOPPED", true);
  Serial.println("[MESH] Battery saver stopped");
}

static void handleBatterySaverStatus(const String &command)
{
  String status = getBatterySaverStatus();
  sendToSerial1(status, true);
}

static void handleCampaign(const String &command)
{
  if (command.startsWith("CAMPAIGN_START:")) {
    bool ok = campaignStart(command.substring(15));
    sendToSerial1(nodeId + ": CAMPAIGN_ACK:" + (ok ? String("START:") + campaignName() : String("INVALID")), true);
  } else if (command == "CAMPAIGN_STOP") {
    String was = campaignName();
    sendToSerial1(nodeId + ": CAMPAIGN_ACK:" + (campaignStop() ? "STOP:" + was : String("NONE")), true);
  } else {
    sendToSerial1(nodeId + ": CAMPAIGN_STATUS:" + (campaignName()[0] ? String(campaignName()) : String("NONE")), true);
  }
}

static void handleBleClassify(const String &command)
{
  bleClassifyEnabled = command.substring(13).toInt() != 0;
  prefs.putBool("bleClassify", bleClassifyEnabled);
  sendToSerial1(nodeId + ": CONFIG_ACK:BLE_CLASSIFY:" + String(bleClassifyEnabled ? 1 : 0), true);
}

static void handleBleLongRange(const String &command)
{
  bleLongRange = command.substring(14).toInt() != 0;
  prefs.putBool("bleLongRange", bleLongRange.load());
  bleApplyScanPhy();
  saveConfiguration();
  sendToSerial1(nodeId + ": CONFIG_ACK:BLE_LONGRANGE:" + String(bleLongRange.load() ? 1 : 0), true);
}

static void handleHbOn(const String &command)
{
  hbEnabled = true;
  prefs.putBool("hbEnabled", true);
  lastSaveTime = 0;
  saveConfiguration();
  Serial.println("[HB] Status heartbeat ENABLED");
  sendToSerial1(nodeId + ": HB_ACK:ENABLED", true);
}

static void handleHbOff(const String &command)
{
  hbEnabled = false;
  prefs.putBool("hbEnabled", false);
  lastSaveTime = 0;
  saveConfiguration();
  Serial.println("[HB] Status heartbeat DISABLED");
  sendToSerial1(nodeId + ": HB_ACK:DISABLED", true);
}

static void handleHbInterval(const String &command)
{
  uint32_t minutes = command.substring(12).toInt();
  if (minutes < 1) minutes = 1;
  if (minutes > 60) minutes = 60;
  hbInterval = minutes * 60000;
  prefs.putUInt("hbInterval", hbInterval);
  saveConfiguration();
  Serial.printf("[HB] Interval set to %u min\n", minutes);
  sendToSerial1(nodeId + ": HB_ACK:INTERVAL " + String(minutes) + "min", true);
}

static void handleCalibrate(const String &command)
{
  String rest = command.substring(10);
  int c = rest.lastIndexOf(':');
  String err = "INVALID";
  bool ok = c > 0 && calibratePathLoss(rest.substring(0, c), rest.substring(c + 1).toFloat(), &err);
  sendToSerial1(getNodeId() + ": CALIBRATE_ACK:" + (ok ? String("STARTED") : err), true);
}

static void handleCalibrateReset(const String &command)
{
  (void)command;
  calibrationReset();
  sendToSerial1(getNodeId() + ": CALIBRATE_ACK:RESET", true);
}

// Handler replies; must never re-enter the dispatcher as commands.
static bool meshIsResponse(const String &payload)
{
  static const char *kResponses[] = {
    "STOP_ACK", "SCAN_ACK", "BASELINE_ACK", "DEVICE_SCAN_ACK", "DRONE_ACK", "DEAUTH_ACK",
    "RANDOMIZATION_ACK", "PROBE_ACK", "CONFIG_ACK", "DEDUP_CLEAR_ACK", "TRI_ACK",
    "TRI_START_ACK", "TRIANGULATE_STOP_ACK", "TRIANGULATE_RESULTS_START",
    "TRIANGULATE_RESULTS_END", "TRIANGULATE_RESULTS:NO_DATA", "ERASE_ACK", "ERASE_TOKEN:",
    "FACTORY_RESET_ACK", "AUTOERASE_ACK", "BATTERY_SAVER_ACK", "HB_ACK", "SENTINEL_ACK",
    "SENTINEL_MODE_ACK", "SENTINEL_BOOT_ACK", "GROUP_ACK", "DETECT_CFG_ACK", "DETECT_CFG_LEN:",
    "INCIDENTS_LEN:", "INCIDENTS_CLEAR_ACK", "SETUP_MODE:", "T_D:", "T_C:", "T_F:",
    "STATUS: ", "BASELINE_STATUS: ", "VIBRATION_STATUS: ", "AUTOERASE_STATUS: ",
    "BATTERY_SAVER_STATUS: ", "SENTINEL_STATUS: ", "VIBSCAN_ACK", "VIBSCAN_STATUS: ",
    "ATTACKER_TRILAT_ACK", "ATTACKER_TRILAT_STATUS: ", "STATUS_BOOT: ",
    "DETECT_JSON_ACK", "DETECT_JSON_LEN:", "DETECT_CLEAR_ACK", "DETECT_COUNTS: ",
    "DETECT_VERBOSE_ACK", "TOF_PING_ACK", "KARMA_ACK", "HUNT_COOLDOWN_ACK", "QUORUM_ACK",
    "ATTACK_RESPONSE_ACK", "PCAP_AUTO_ACK", "PCAP_DELETE_ACK", "CALIBRATE_ACK", "CALIBRATE_DONE:",
    "RADIO_KNOWN_ACK", "SELF_RADIO_ACK"
  };
  for (const char *p : kResponses) {
    if (payload.startsWith(p)) return true;
  }
  return false;
}

static std::mutex s_schedMutex;
static String s_sched;
static bool s_schedLoaded = false;

static void schedLoad() {
  if (s_schedLoaded) return;
  s_sched = prefsGetString("sched", "");
  s_schedLoaded = true;
}

static bool schedPathOk(const String &p) {
  return p == "/scan" || p == "/sniffer" || p == "/drone";
}

static bool schedParam(const String &body, const char *key, String &out) {
  String k = String(key) + "=";
  int p = 0;
  while (p <= (int)body.length()) {
    int amp = body.indexOf('&', p);
    if (amp < 0) amp = body.length();
    String kv = body.substring(p, amp);
    if (kv == key) { out = ""; return true; }
    if (kv.startsWith(k)) { out = kv.substring(k.length()); return true; }
    p = amp + 1;
  }
  return false;
}

static String schedArg(const String &body, const char *key, const String &def) {
  String v;
  return schedParam(body, key, v) && v.length() ? v : def;
}

static String schedBodySetSecs(const String &body, uint32_t secs) {
  String out;
  int p = 0;
  while (p <= (int)body.length()) {
    int amp = body.indexOf('&', p);
    if (amp < 0) amp = body.length();
    String kv = body.substring(p, amp);
    if (kv.length() && !kv.startsWith("secs=")) out += (out.length() ? "&" : "") + kv;
    p = amp + 1;
  }
  return out + (out.length() ? "&" : "") + "secs=" + String(secs);
}

static String s_runPath, s_runBody, s_resumePath, s_resumeBody;
static uint32_t s_runEndMs = 0;

static bool schedScanBusy() {
  return scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive;
}

bool schedulerYieldRadio(const char *who) {
  if (!s_runEndMs || !schedScanBusy()) return false;
  int32_t left = (int32_t)(s_runEndMs - millis()) / 1000;
  s_runEndMs = 0;
  if (left >= 10) {
    s_resumePath = s_runPath;
    s_resumeBody = schedBodySetSecs(s_runBody, (uint32_t)left);
  }
  Serial.printf("[SCHED] %s interrupts scheduled scan, %lds left%s\n", who, (long)left, left >= 10 ? ", resumes after" : "");
  stopAllScans();
  return true;
}

static void schedMarkRunning(const String &path, const String &body) {
  s_runPath = path;
  s_runBody = body;
  uint32_t secs = (uint32_t)schedArg(body, "secs", "60").toInt();
  s_runEndMs = millis() + (secs ? secs : 60) * 1000UL;
  if (!s_runEndMs) s_runEndMs = 1;
}

static String schedCommand(const String &path, const String &body) {
  String v;
  bool forever = schedParam(body, "forever", v);
  String secs = schedArg(body, "secs", "60");
  String tail = forever ? String(":FOREVER") : String();
  if (path == "/scan") {
    String ch;
    String chPart = schedParam(body, "ch", ch) && ch.length() ? ":" + ch : String();
    return "SCAN_START:" + schedArg(body, "mode", "0") + ":" + secs + chPart + tail;
  }
  if (path == "/drone") return "DRONE_START:" + secs + tail;
  String det = schedArg(body, "detection", "device-scan");
  if (det == "device-scan") return "DEVICE_SCAN_START:" + schedArg(body, "deviceScanMode", "2") + ":" + secs + tail;
  if (det == "probe-scan") return "PROBE_START:" + schedArg(body, "probeScanMode", "2") + ":" + secs + tail;
  if (det == "randomization-detection") return "RANDOMIZATION_START:" + schedArg(body, "randomizationMode", "2") + ":" + secs + tail;
  if (det == "deauth") return "DEAUTH_START:" + secs + tail;
  if (det == "baseline") return "BASELINE_START:" + secs + tail;
  return String();
}

static int schedAddBlock(const String &at, long period, const String &path, const String &body, String &msg) {
  int y, mo, d, h, mi;
  if (sscanf(at.c_str(), "%d-%d-%dT%d:%d", &y, &mo, &d, &h, &mi) != 5 ||
      mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59) {
    msg = "Invalid start time";
    return 400;
  }
  long next = (long)nodeLocalToEpoch(y, mo, d, h, mi);
  if (next < 1609459200 || period < 0 || (period > 0 && period < 600) || period > 2678400) {
    msg = "Invalid start time or repeat";
    return 400;
  }
  if (!schedPathOk(path) || body.indexOf('\n') >= 0 || body.indexOf('|') >= 0 || body.length() > 1024 ||
      !schedCommand(path, body).length()) {
    msg = "Invalid scan request";
    return 400;
  }
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoad();
  String ln = String((uint32_t)next) + "|" + String(period) + "|" + path + "|" + body + "\n";
  if (s_sched.startsWith(ln) || s_sched.indexOf("\n" + ln) >= 0) {
    msg = "Block already scheduled";
    return 200;
  }
  int count = 0;
  for (unsigned i = 0; i < s_sched.length(); i++) if (s_sched[i] == '\n') count++;
  if (count >= 8 || s_sched.length() + ln.length() > 3800) {
    msg = "Schedule full: 8 blocks or 3800 bytes of NVS per schedule";
    return 413;
  }
  s_sched += ln;
  prefs.putString("sched", s_sched);
  msg = "Block added";
  return 200;
}

static void handleSchedAdd(const String &command)
{
  String p = command.substring(10);
  int a = p.indexOf('|'), b = p.indexOf('|', a + 1), c = p.indexOf('|', b + 1);
  if (a < 0 || b < 0 || c < 0) {
    sendToSerial1(nodeId + ": SCHED_ACK:INVALID", true);
    return;
  }
  String msg;
  int code = schedAddBlock(p.substring(0, a), p.substring(a + 1, b).toInt(), p.substring(b + 1, c), p.substring(c + 1), msg);
  Serial.printf("[SCHED] SCHED_ADD -> %d %s\n", code, msg.c_str());
  sendToSerial1(nodeId + ": SCHED_ACK:" + (code == 200 ? String("OK") : String("ERR ") + msg), true);
}

static void handleSchedList()
{
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoad();
  int p = 0, i = 1;
  while (p < (int)s_sched.length()) {
    int nl = s_sched.indexOf('\n', p);
    if (nl < 0) nl = s_sched.length();
    String ln = s_sched.substring(p, nl);
    p = nl + 1;
    int a = ln.indexOf('|');
    const String local = nodeLocalString((time_t)ln.substring(0, a).toInt());
    Serial.printf("[SCHED] %d next=%s %s\n", i, local.c_str(), ln.c_str());
    String item = nodeId + ": SCHED_ITEM:" + String(i) + ":" + local + ln.substring(a);
    const int cap = g_meshcoreTransport ? (int)meshcoreTextCap() : MAX_MESH_SIZE;
    if ((int)item.length() > cap) item = item.substring(0, cap);
    sendToSerial1(item, true);
    i++;
  }
  sendToSerial1(nodeId + ": SCHED_LIST:" + String(i - 1), true);
}

static void handleSchedDel(const String &command)
{
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoad();
  int want = command.substring(10).toInt();
  String out;
  int p = 0, i = 1;
  bool ok = false;
  while (p < (int)s_sched.length()) {
    int nl = s_sched.indexOf('\n', p);
    if (nl < 0) nl = s_sched.length();
    String ln = s_sched.substring(p, nl);
    p = nl + 1;
    if (i++ == want && !ok) { ok = true; continue; }
    out += ln + "\n";
  }
  if (ok) {
    s_sched = out;
    prefs.putString("sched", s_sched);
  }
  sendToSerial1(nodeId + (ok ? ": SCHED_ACK:DELETED" : ": SCHED_ACK:NOT_FOUND"), true);
}

#if AH_SELFTEST
static String selftestTail(const char *path, size_t n) {
  File f = SafeSD::open(path, FILE_READ);
  if (!f) return String();
  size_t sz = f.size();
  if (sz > n) f.seek(sz - n);
  String out;
  while (f.available()) out += (char)f.read();
  f.close();
  return out;
}

static void selftestReport(const char *name, bool pass, const String &detail) {
  Serial.printf("[SELFTEST] %s %s %s\n", name, pass ? "PASS" : "FAIL", detail.c_str());
}

static std::vector<void *> g_selftestBlocks;
static void selftestSqueezeInternal(uint32_t targetFreeBytes) {
  size_t before = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
  while (heap_caps_get_free_size(MALLOC_CAP_INTERNAL) > targetFreeBytes) {
    void *p = heap_caps_malloc(2048, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!p) break;
    g_selftestBlocks.push_back(p);
  }
  Serial.printf("[SELFTEST] squeeze internal %u -> %u (%u blocks) integrity=%s\n",
                (unsigned)before, (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)g_selftestBlocks.size(),
                heap_caps_check_integrity_all(true) ? "OK" : "CORRUPT");
}
static void selftestRelease() {
  for (void *p : g_selftestBlocks) heap_caps_free(p);
  g_selftestBlocks.clear();
  Serial.printf("[SELFTEST] released, internal=%u psram=%u\n",
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
}
static void selftestSqueezePsram(uint32_t targetFreeBytes) {
  const size_t kBlock = 65536;
  size_t before = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
  while (heap_caps_get_free_size(MALLOC_CAP_SPIRAM) > targetFreeBytes + kBlock) {
    void *p = heap_caps_malloc(kBlock, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) break;
    g_selftestBlocks.push_back(p);
  }
  Serial.printf("[SELFTEST] squeeze psram %u -> %u (%u blocks)\n", (unsigned)before,
                (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM), (unsigned)g_selftestBlocks.size());
}
// Feeds n distinct synthetic APs through apInfoQueue, the promiscuous capture path the device scan drains.
static uint32_t s_floodSalt = 0;
static void selftestApFloodTask(void *pv) {
  const uint32_t n = (uint32_t)(uintptr_t)pv;
  const uint32_t salt = s_floodSalt ? s_floodSalt : esp_random();
  uint32_t sent = 0, dropped = 0;
  for (uint32_t i = 0; i < n && apInfoQueue && apCaptureEnabled.load(); i++) {
    ApInfoEvent ev = {};
    ev.bssid[0] = 0x02;
    ev.bssid[1] = (uint8_t)(salt >> 8);
    ev.bssid[2] = (uint8_t)(i >> 24);
    ev.bssid[3] = (uint8_t)(i >> 16);
    ev.bssid[4] = (uint8_t)(i >> 8);
    ev.bssid[5] = (uint8_t)i;
    ev.rssi = -40;
    ev.channel = 6;
    ev.auth = 3;
    snprintf(ev.ssid, sizeof(ev.ssid), "STFLOOD%u", (unsigned)i);
    if (xQueueSend(apInfoQueue, &ev, pdMS_TO_TICKS(200)) == pdTRUE) sent++;
    else dropped++;
  }
  Serial.printf("[SELFTEST] apflood sent=%u dropped=%u\n", (unsigned)sent, (unsigned)dropped);
  vTaskDelete(nullptr);
}

static void selftestCampaignCheck() {
  bool stopped = campaignStop();
  selftestReport("camp_stop", stopped && !campaignName()[0], String("name='") + campaignName() + "'");
  logEventToSD("/selftest.jsonl", "{\"t\":2,\"k\":\"st\"}");
  String log = selftestTail("/antihunter.log", 8192);
  int li = log.indexOf("[C:st1] SELFTEST_PROBE camp");
  selftestReport("log_tag", li >= 0, li >= 0 ? log.substring(li, log.indexOf('\n', li)) : String("missing"));
  String csv = selftestTail(CAMPAIGN_FILE, 1024);
  int cs = csv.lastIndexOf("START,st1,"), ce = csv.lastIndexOf("STOP,st1,");
  selftestReport("csv_start_stop", cs >= 0 && ce > cs, cs >= 0 ? csv.substring(cs) : String("missing"));
  String js = selftestTail("/selftest.jsonl", 512);
  int j1 = js.lastIndexOf("{\"campaign\":\"st1\",\"t\":1,\"k\":\"st\"}");
  int j2 = js.lastIndexOf("{\"t\":2,\"k\":\"st\"}");
  selftestReport("jsonl_campaign", j1 >= 0, j1 >= 0 ? js.substring(j1, js.indexOf('\n', j1)) : String("missing"));
  selftestReport("jsonl_nocamp_after_stop", j2 > j1 && j2 >= 0 && js.charAt(j2 - 1) == '\n', j2 >= 0 ? js.substring(j2, js.indexOf('\n', j2)) : String("missing"));
}
#endif

static const char *const kCmdAliases[][2] = {
  {"CC", "CONFIG_CHANNELS"},      {"CEP", "CONFIG_ERASE_PSK"},       {"CDT", "CONFIG_DEDUP_TTL"},
  {"CSD", "CONFIG_SESSION_DEDUP"}, {"MDC", "MESH_DEDUP_CLEAR"},      {"CT", "CONFIG_TARGETS"},
  {"PDX", "PROBE_DB_CLEAR"},       {"BLR", "BASELINE_RESET"},        {"RRX", "RANDOMIZATION_RESET"},
  {"DCX", "DETECT_CLEAR"},
  {"CN", "CONFIG_NODEID"},        {"CR", "CONFIG_RSSI"},             {"SS", "SCAN_START"},
  {"BLS", "BASELINE_START"},      {"BLQ", "BASELINE_STATUS"},        {"BLW", "BASELINE_WATCH"},
  {"DS", "DEVICE_SCAN_START"},    {"DR", "DRONE_START"},             {"DA", "DEAUTH_START"},
  {"MTC", "MESH_TX_CANCEL"},      {"RS", "RANDOMIZATION_START"},     {"PS", "PROBE_START"},
  {"PX", "PROBE_STOP"},           {"PCS", "PCAP_START"},             {"PCX", "PCAP_STOP"},
  {"SDR", "SD_REPAIR"},           {"PCL", "PCAP_LIMITS"},            {"PCA", "PCAP_AUTO"},
  {"X", "STOP"},                  {"SE1", "SENTINEL_ON"},            {"SE0", "SENTINEL_OFF"},
  {"SEQ", "SENTINEL_STATUS"},     {"SEM", "SENTINEL_MODE"},          {"SEB", "SENTINEL_BOOT"},
  {"AT", "ATTACKER_TRILAT"},      {"ATQ", "ATTACKER_TRILAT_STATUS"}, {"GR", "GROUP"},
  {"DCG", "DETECT_CFG_GET"},      {"DC", "DETECT_CFG"},              {"DCN", "DETECT_COUNTS"},
  {"IN", "INCIDENTS"},            {"INX", "INCIDENTS_CLEAR"},        {"ST", "STATUS"},
  {"SUM", "SUMMARY"},             {"VQ", "VIBRATION_STATUS"},        {"V1", "VIBRATION_ON"},
  {"V0", "VIBRATION_OFF"},        {"VSS", "VIBSCAN_SET"},            {"VSQ", "VIBSCAN_STATUS"},
  {"SA", "SCHED_ADD"},            {"SL", "SCHED_LIST"},              {"SD", "SCHED_DEL"},
  {"TS", "TRIANGULATE_START"},    {"TX", "TRIANGULATE_STOP"},        {"TCS", "TRI_CYCLE_START"},
  {"TR", "TRIANGULATE_RESULTS"},  {"EF", "ERASE_FORCE"},             {"EC", "ERASE_CANCEL"},
  {"ER", "ERASE_REQUEST"},        {"FR", "FACTORY_RESET"},           {"AE1", "AUTOERASE_ENABLE"},
  {"AE0", "AUTOERASE_DISABLE"},   {"AEQ", "AUTOERASE_STATUS"},       {"BSS", "BATTERY_SAVER_START"},
  {"BSX", "BATTERY_SAVER_STOP"},  {"BSQ", "BATTERY_SAVER_STATUS"},   {"CS", "CAMPAIGN_START"},
  {"CX", "CAMPAIGN_STOP"},        {"CQ", "CAMPAIGN_STATUS"},         {"BC", "BLE_CLASSIFY"},  {"BL5", "BLE_LONGRANGE"},
  {"HB1", "HB_ON"},               {"HB0", "HB_OFF"},                 {"HBI", "HB_INTERVAL"},
  {"CB", "CONFIG_BAND"},          {"CIM", "CSI_MOTION_START"},       {"CIE", "CSI_EXCLUDE"},
  {"CIC", "CSI_CFG"},             {"CIQ", "CSI_STATUS"},             {"CIJ", "CSI_JSON"},
  {"CIR", "CSI_RECAL"},           {"DBX", "DEVICE_DB_CLEAR"},
  {"CAL", "CALIBRATE"},           {"CALX", "CALIBRATE_RESET"},
  {"RKA", "RADIO_KNOWN_ADD"},     {"RKD", "RADIO_KNOWN_DEL"},        {"RKX", "RADIO_KNOWN_CLEAR"},
  {"SRS", "SELF_RADIO_SET"},      {"SRC", "SELF_RADIO_CLEAR"},      {"SRG", "SELF_RADIO_GET"},
};

String meshExpandCommand(const String &cmd)
{
  int end = 0;
  while (end < (int)cmd.length() && cmd[end] != ':' && cmd[end] != ' ') end++;
  String verb = cmd.substring(0, end);
  verb.toUpperCase();
  for (const auto &a : kCmdAliases) {
    if (verb == a[0]) { verb = a[1]; break; }
  }
  if (end < (int)cmd.length() && cmd[end] == ' ') {
    struct tm lt = {};
    const struct tm *now = nullptr;
    const time_t epoch = verb == "SCHED_ADD" ? getRTCEpoch() : 0;
    if (epoch > 1609459200 && sscanf(nodeLocalString(epoch).c_str(), "%d-%d-%dT%d:%d", &lt.tm_year, &lt.tm_mon,
                                      &lt.tm_mday, &lt.tm_hour, &lt.tm_min) == 5) {
      lt.tm_year -= 1900;
      lt.tm_mon -= 1;
      now = &lt;
    }
    std::string out;
    if (humancmd::translate(verb.c_str(), cmd.substring(end + 1).c_str(), now, out)) return String(out.c_str());
  }
  return verb + cmd.substring(end);
}

String meshRedactSecrets(const String &line)
{
  String sender, body;
  meshSplitSender(line, sender, body);
  int v = 0;
  if (body.startsWith("@")) {
    v = body.indexOf(' ') + 1;
    if (v == 0) return line;
  }
  const String rest = body.substring(v);
  const String head = line.substring(0, line.length() - rest.length());
  String r = rest;
  while (r.length() && isspace((unsigned char)r[r.length() - 1])) r.remove(r.length() - 1);
  int vend = 0;
  while (vend < (int)r.length() && r[vend] != ':' && r[vend] != ' ' && r[vend] != '\t') vend++;
  String verb = meshExpandCommand(r.substring(0, vend));
  const bool lastField = verb == "FACTORY_RESET" || verb == "AUTOERASE_ENABLE";
  if (!lastField && verb != "ERASE_FORCE" && verb != "ERASE_CANCEL" && verb != "AUTOERASE_DISABLE" &&
      verb != "CONFIG_ERASE_PSK") return line;
  if (vend >= (int)r.length()) return line;
  const int cut = r[vend] != ':' ? vend : (lastField ? r.lastIndexOf(':') : vend);
  return head + r.substring(0, cut + 1) + "***";
}

static std::recursive_mutex g_cmdMutex;
static void fleetOnWhat(const String &prefix);

static bool cmdIs(const String &command, const char *verb)
{
  const size_t n = strlen(verb);
  return command.startsWith(verb) && (command.length() == n || command.charAt(n) == ':');
}

void processCommand(const String &commandRaw, const String &targetId = "")
{
  std::lock_guard<std::recursive_mutex> cmdLock(g_cmdMutex);
  String command = commandRaw;
  command.trim();
#if defined(AH_DEBUG_VERBOSE) && (AH_DEBUG_VERBOSE)
  Serial.printf("[DEBUG_RAW] Command length: %d, starts with: '%.30s'\n",
                command.length(), command.c_str());
#endif
  if (meshIsResponse(command)) {
    Serial.println("[MESH] Response frame - not dispatched as command");
    return;
  }
  if (command.startsWith("CONFIG_CHANNELS:"))         handleConfigChannels(command);
  else if (command.startsWith("CONFIG_ERASE_PSK:"))    handleConfigErasePsk(command);
  else if (command.startsWith("CONFIG_TARGETS:"))     handleConfigTargets(command);
  else if (command.startsWith("CONFIG_NODEID:"))      handleConfigNodeId(command);
  else if (command.startsWith("CONFIG_RSSI:"))        handleConfigRssi(command);
  else if (command.startsWith("CONFIG_DEDUP_TTL:"))   handleConfigDedupTtl(command);
  else if (command.startsWith("CONFIG_SESSION_DEDUP:")) handleConfigSessionDedup(command);
  else if (command == "MESH_DEDUP_CLEAR")             handleMeshDedupClear();
  else if (command == "DEVICE_DB_CLEAR")              handleDeviceDbClear();
  else if (command.startsWith("CONFIG_BAND:"))        handleConfigBand(command);
  else if (command == "PROBE_DB_CLEAR")               handleProbeDbClear();
  else if (command == "BASELINE_RESET")               handleBaselineReset();
  else if (command == "RANDOMIZATION_RESET")          handleRandomizationReset();
  else if (command.startsWith("SCAN_START:"))         handleScanStart(command);
  else if (command.startsWith("SCHED_ADD:"))          handleSchedAdd(command);
  else if (command == "SCHED_LIST")                   handleSchedList();
  else if (command.startsWith("SCHED_DEL:"))          handleSchedDel(command);
  else if (command.startsWith("FLEET_WHAT:"))         fleetOnWhat(command.substring(11));
  else if (command.startsWith("BASELINE_START:"))     handleBaselineStart(command);
  else if (command == "BASELINE_STATUS")              handleBaselineStatus(command);
  else if (command == "BASELINE_WATCH")               handleBaselineWatch(command);
  else if (command.startsWith("DEVICE_SCAN_START:"))  handleDeviceScanStart(command);
  else if (command.startsWith("DEVICE_RESEND:"))       deviceScanResend(command.substring(14));
  else if (command.startsWith("DRONE_START:"))        handleDroneStart(command);
  else if (command.startsWith("DEAUTH_START:"))       handleDeauthStart(command);
  else if (command.startsWith("CSI_MOTION_START:"))   handleCsiMotionStart(command);
  else if (command.startsWith("CSI_EXCLUDE:"))        handleCsiExclude(command);
  else if (command.startsWith("CSI_CFG:"))            handleCsiCfg(command);
  else if (command == "CSI_STATUS")                   handleCsiStatus();
  else if (command == "CSI_JSON")                     handleCsiJson();
  else if (command == "CSI_RECAL")                    handleCsiRecal();
  else if (command == "MESH_TX_CANCEL")               handleMeshTxCancel();
  else if (command.startsWith("RANDOMIZATION_START:")) handleRandomizationStart(command);
  else if (command.startsWith("PROBE_START:"))        handleProbeStart(command);
  else if (command == "PROBE_STOP")                   handleProbeStop(command);
  else if (command.startsWith("PROBE_HIT "))          handleProbeHit(command);
  else if (command.startsWith("PCAP_START:"))         handlePcapStart(command);
  else if (command == "PCAP_STOP")                    handlePcapStop(command);
  else if (cmdIs(command, "PCAP_LIMITS"))               handlePcapLimits(command);
  else if (cmdIs(command, "SD_REPAIR"))                 handleSdRepair(command);
  else if (command == "STOP")                         handleStop(command);
#if AH_SELFTEST
  else if (command == "SELFTEST_VIBSCAN") {
      vibAutoScanPending = true;
  }
  else if (command == "SELFTEST_CHANNELS") {
      extern std::vector<uint8_t> CHANNELS;
      String s;
      for (uint8_t c : CHANNELS) s += String(c) + ",";
      Serial.printf("[SELFTEST] channels %s sweep=%d\n", s.c_str(), (int)g_sweepHopChannels);
  }
  else if (command == "SELFTEST_ATTACK") {
      const uint8_t m[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
      attack_responseArm(m, "SELFTEST");
  }
  else if (command.startsWith("SELFTEST_INJECT:")) {
      static uint32_t s_injArgs[2];
      const String a = command.substring(16);
      const int colon = a.indexOf(':');
      s_injArgs[0] = (uint32_t)(colon < 0 ? a : a.substring(0, colon)).toInt();
      s_injArgs[1] = colon < 0 ? 0 : (uint32_t)a.substring(colon + 1).toInt();
      xTaskCreate([](void *pv) {
          extern void selftestInjectDevices(uint32_t, uint32_t);
          const uint32_t *args = static_cast<const uint32_t *>(pv);
          selftestInjectDevices(args[0], args[1]);
          vTaskDelete(nullptr);
      }, "stinject", 4096, s_injArgs, 1, nullptr);
  }
  else if (command.startsWith("SELFTEST_BLEADV:")) {
      extern void selftestBleAdvertise(uint32_t, uint32_t, bool, bool);
      String p = command.substring(16);
      int c = p.indexOf(':');
      uint32_t n = (uint32_t)(c > 0 ? p.substring(0, c) : p).toInt();
      uint32_t ms = (uint32_t)(c > 0 ? p.substring(c + 1).toInt() : 200);
      selftestBleAdvertise(n, ms, p.indexOf(":C") > 0, p.indexOf(":R") > 0);
  }
  else if (command.startsWith("SELFTEST_BLEPHY:")) {
      extern void selftestBlePhy(uint8_t);
      selftestBlePhy((uint8_t)command.substring(16).toInt());
  }
  else if (command.startsWith("SELFTEST_DEAUTHFLOOD:")) {
      extern void selftestDeauthFlood(uint32_t);
      selftestDeauthFlood((uint32_t)command.substring(21).toInt());
  }
  else if (command.startsWith("SELFTEST_EAPOLFLOOD:")) {
      extern void selftestEapolFlood(uint32_t);
      selftestEapolFlood((uint32_t)command.substring(20).toInt());
  }
  else if (command.startsWith("SELFTEST_MESHRX:")) {
      String line = command.substring(16);
      line.replace("|", ": ");
      processMeshMessage(line);
  }
  else if (command == "SELFTEST_TRISTATE") {
      extern void selftestTriState();
      selftestTriState();
  }
  else if (command == "SELFTEST_CAMP1") {
      bool ok = campaignStart("st1");
      logToSD("SELFTEST_PROBE camp");
      logEventToSD("/selftest.jsonl", "{\"t\":1,\"k\":\"st\"}");
      Serial.printf("[SELFTEST] camp1 start=%d name=%s\n", (int)ok, campaignName());
  }
  else if (command == "SELFTEST_CAMP2")               selftestCampaignCheck();
  else if (command.startsWith("SELFTEST_SQUEEZE:"))   selftestSqueezeInternal((uint32_t)command.substring(17).toInt());
  else if (command == "SELFTEST_RELEASE")             selftestRelease();
  else if (command.startsWith("SELFTEST_PSQUEEZE:"))  selftestSqueezePsram((uint32_t)command.substring(18).toInt());
  else if (command.startsWith("SELFTEST_MESH:")) {
      meshEnabled = command.substring(14).toInt() != 0;
      Serial.printf("[SELFTEST] mesh %d\n", (int)meshEnabled);
  }
  else if (command.startsWith("SELFTEST_APFLOOD:")) {
      const String a = command.substring(17);
      const int colon = a.indexOf(':');
      const uint32_t n = (uint32_t)(colon < 0 ? a : a.substring(0, colon)).toInt();
      s_floodSalt = colon < 0 ? 0 : (uint32_t)strtoul(a.substring(colon + 1).c_str(), nullptr, 0);
      if (!apInfoQueue || !apCaptureEnabled.load()) Serial.println("[SELFTEST] apflood needs a running Wi-Fi device scan");
      else xTaskCreate(selftestApFloodTask, "stapflood", 3072, (void *)(uintptr_t)n, 1, nullptr);
  }
  else if (command.startsWith("SELFTEST_DEVDBSWEEP:")) {
      extern size_t deviceDBForceSweep(uint32_t maxAgeSecs);
      const uint32_t secs = (uint32_t)command.substring(20).toInt();
      Serial.printf("[SELFTEST] devdb sweep: forgot %u idle devices from memory\n",
                    (unsigned)deviceDBForceSweep(secs));
  }
  else if (command.startsWith("SELFTEST_TX:")) { Serial.printf("[SELFTEST] tx %d\n", (int)sendToSerial1(command.substring(12), true)); }
  else if (command.startsWith("SELFTEST_DUMP:")) {
      String p = command.substring(14);
      int c = p.lastIndexOf(':');
      String path = c > 0 ? p.substring(0, c) : p;
      size_t n = c > 0 ? (size_t)p.substring(c + 1).toInt() : 65536;
      File f = SafeSD::open(path.c_str(), FILE_READ);
      if (!f) { Serial.printf("[DUMP-END] %s missing\n", path.c_str()); return; }
      size_t sz = f.size();
      if (sz > n) { f.seek(sz - n); f.readStringUntil('\n'); }
      Serial.printf("[DUMP-BEGIN] %s %u\n", path.c_str(), (unsigned)sz);
      while (f.available()) {
        String line = f.readStringUntil('\n');
        Serial.printf("[DUMP] %s\n", line.c_str());
        Serial.flush();
      }
      f.close();
      Serial.printf("[DUMP-END] %s\n", path.c_str());
  }
#endif
  else if (command == "SENTINEL_ON")                  handleSentinelOn(command);
  else if (command == "SENTINEL_OFF")                 handleSentinelOff(command);
  else if (command == "SENTINEL_STATUS")              handleSentinelStatus(command);
  else if (command.startsWith("SENTINEL_MODE:"))      handleSentinelMode(command);
  else if (command.startsWith("SENTINEL_BOOT:"))      handleSentinelBoot(command);
  else if (command.startsWith("GROUP:"))              handleGroup(command);
  else if (cmdIs(command, "DETECT_CFG_GET"))          handleDetectCfgGet(command);
  else if (command.startsWith("DETECT_CFG:"))         handleDetectCfg(command);
  else if (cmdIs(command, "INCIDENTS_CLEAR"))         handleIncidentsClear(command);
  else if (command == "DETECT_CLEAR")                 handleDetectClear();
  else if (command.startsWith("RADIO_KNOWN_ADD:"))    handleRadioKnownAdd(command);
  else if (command.startsWith("RADIO_KNOWN_DEL:"))    handleRadioKnownDel(command);
  else if (command == "RADIO_KNOWN_CLEAR")            sendKnownRadioAck(knownradio_clear());
  else if (command.startsWith("SELF_RADIO_SET:"))     sendToSerial1(nodeId + ": SELF_RADIO_ACK:" + (detect_setSelfRadio(command.substring(strlen("SELF_RADIO_SET:"))) ? "OK" : "INVALID"), true);
  else if (command == "SELF_RADIO_CLEAR")             { detect_setSelfRadio(""); sendToSerial1(nodeId + ": SELF_RADIO_ACK:CLEARED", true); }
  else if (command == "SELF_RADIO_GET")               { String p = detect_getSelfRadio(); sendToSerial1(nodeId + ": SELF_RADIO_ACK:" + (p.length() ? p : String("NONE")), true); }
  else if (cmdIs(command, "INCIDENTS"))               handleIncidents(command);
  else if (command == "DETECT_COUNTS")                handleDetectCounts(command);
  else if (command == "PCAP_AUTO" || command.startsWith("PCAP_AUTO:")) handlePcapAuto(command);
  else if (command == "STATUS")                       handleStatus(command);
  else if (command == "SUMMARY")                      handleSummary(command);
  else if (command == "VIBRATION_STATUS")             handleVibrationStatus(command);
  else if (command == "VIBRATION_ON")                 handleVibrationOn(command);
  else if (command == "VIBRATION_OFF")                handleVibrationOff(command);
  else if (command.startsWith("VIBSCAN_SET:"))        handleVibScanSet(command);
  else if (command == "VIBSCAN_STATUS")               handleVibScanStatus(command);
  else if (command == "ATTACKER_TRILAT_STATUS")       handleAttackerTrilatStatus(command);
  else if (command.startsWith("ATTACKER_TRILAT:"))    handleAttackerTrilat(command);
  else if (command.startsWith("TRIANGULATE_START:"))  handleTriangulateStart(command, targetId);
  else if (command == "TRIANGULATE_STOP")             handleTriangulateStop(command);
  else if (command.startsWith("TRI_CYCLE_START:"))    handleTriCycleStart(command);
  else if (command == "TRIANGULATE_RESULTS")          handleTriangulateResults(command);
  else if (command.startsWith("ERASE_FORCE:"))        handleEraseForce(command);
  else if (cmdIs(command, "ERASE_CANCEL"))            handleEraseCancel(command);
  else if (command == "ERASE_REQUEST")                handleEraseRequest(command);
  else if (command.startsWith("FACTORY_RESET:"))      handleFactoryReset(command);
  else if (cmdIs(command, "AUTOERASE_ENABLE"))        handleAutoeraseEnable(command);
  else if (cmdIs(command, "AUTOERASE_DISABLE"))       handleAutoeraseDisable(command);
  else if (command == "AUTOERASE_STATUS")             handleAutoeraseStatus(command);
  else if (cmdIs(command, "BATTERY_SAVER_START"))     handleBatterySaverStart(command);
  else if (command == "BATTERY_SAVER_STOP")           handleBatterySaverStop(command);
  else if (command == "BATTERY_SAVER_STATUS")         handleBatterySaverStatus(command);
  else if (command.startsWith("CAMPAIGN_START:") || command == "CAMPAIGN_STOP" ||
           command == "CAMPAIGN_STATUS")              handleCampaign(command);
  else if (command.startsWith("BLE_CLASSIFY:"))       handleBleClassify(command);
  else if (command.startsWith("BLE_LONGRANGE:"))      handleBleLongRange(command);
  else if (command == "HB_ON")                        handleHbOn(command);
  else if (command == "HB_OFF")                       handleHbOff(command);
  else if (command.startsWith("HB_INTERVAL:"))        handleHbInterval(command);
  else if (command.startsWith("CALIBRATE:"))          handleCalibrate(command);
  else if (command == "CALIBRATE_RESET")              handleCalibrateReset(command);
}

static String buildVibAutoScanCommand(uint8_t mode, uint16_t durSecs)
{
  String dur = (durSecs == 0) ? String("0:FOREVER") : String(durSecs);
  switch (mode) {
    case 1: return "DEVICE_SCAN_START:2:" + dur;
    case 2: return "PROBE_START:2:" + dur;
    case 3: return "RANDOMIZATION_START:2:" + dur;
    case 4: return "SCAN_START:2:" + String(durSecs) + ":1,2,3,4,5,6,7,8,9,10,11" + (durSecs == 0 ? ":FOREVER" : "");
    case 5: return "DRONE_START:" + dur;
    case 6: return "DEAUTH_START:" + dur;
    case 7: return "BASELINE_START:" + dur;
    case 8: return durSecs ? "PCAP_START:0:" + String(durSecs) + ":0" : String();
    default: return String();
  }
}

static uint32_t s_vibWaitSince = 0;

static bool vibAutoScanWaiting() { return s_vibWaitSince != 0; }

void serviceVibrationAutoScan()
{
  if (!vibAutoScanPending) return;
  vibAutoScanPending = false;
  if (!vibAutoScanEnabled || vibAutoScanMode == 0) { s_vibWaitSince = 0; return; }
  if (scanning || workerTaskHandle || blueTeamTaskHandle || triangulationActive) {
    if (s_vibWaitSince && millis() - s_vibWaitSince < 30000) { vibAutoScanPending = true; return; }
    if (!s_vibWaitSince && vibAutoScanPreempt && schedulerYieldRadio("Vibration auto-scan")) {
      s_vibWaitSince = millis();
      if (!s_vibWaitSince) s_vibWaitSince = 1;
      vibAutoScanPending = true;
      return;
    }
    s_vibWaitSince = 0;
    Serial.println("[VIBSCAN] Auto-scan skipped: scan already running");
    return;
  }
  s_vibWaitSince = 0;
  unsigned long now = millis();
  if (lastVibAutoScanFire != 0 && (now - lastVibAutoScanFire) < vibAutoScanCooldownMs) {
    Serial.println("[VIBSCAN] Auto-scan skipped: cooldown");
    return;
  }
  String cmd = buildVibAutoScanCommand(vibAutoScanMode, vibAutoScanDuration);
  if (cmd.length() == 0) return;
  if (vibAutoScanMode == 8) setPcapAutoTriggered(true);
  lastVibAutoScanFire = now;
  Serial.printf("[VIBSCAN] Vibration-triggered auto-scan (mode %u): %s\n", vibAutoScanMode, cmd.c_str());
  processCommand(cmd, "");
}

void scheduleTick()
{
  static uint32_t last = 0;
  if (millis() - last < 5000) return;
  last = millis();
  if (s_runEndMs && !schedScanBusy()) s_runEndMs = 0;
  if (schedScanBusy()) return;
  if (attack_responsePending() || vibAutoScanPending || vibAutoScanWaiting()) return;
  if (s_resumePath.length()) {
    String rcmd = schedCommand(s_resumePath, s_resumeBody);
    Serial.printf("[SCHED] Resuming: %s\n", rcmd.c_str());
    if (rcmd.length()) {
      processCommand(rcmd, "");
      if (schedScanBusy()) schedMarkRunning(s_resumePath, s_resumeBody);
    }
    s_resumePath = "";
    s_resumeBody = "";
    return;
  }
  time_t now = getRTCEpoch();
  if (now < 1609459200) return;
  String fireLine;
  {
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoad();
  if (!s_sched.length()) return;
  String out;
  int p = 0;
  while (p < (int)s_sched.length()) {
    int nl = s_sched.indexOf('\n', p);
    if (nl < 0) nl = s_sched.length();
    String ln = s_sched.substring(p, nl);
    p = nl + 1;
    int a = ln.indexOf('|'), b = ln.indexOf('|', a + 1), c = ln.indexOf('|', b + 1);
    if (a < 0 || b < 0 || c < 0 || !schedPathOk(ln.substring(b + 1, c))) continue;
    if (!fireLine.length() && (time_t)ln.substring(0, a).toInt() <= now) {
      fireLine = ln;
      time_t next = (time_t)ln.substring(0, a).toInt();
      uint32_t period = (uint32_t)ln.substring(a + 1, b).toInt();
      if (!period) continue;
      while (next <= now) next = (period % 86400 == 0) ? nodeLocalAddDays(next, period / 86400) : next + period;
      ln = String((uint32_t)next) + ln.substring(a);
    }
    out += ln + "\n";
  }
  if (out != s_sched) {
    s_sched = out;
    prefs.putString("sched", s_sched);
  }
  }
  if (!fireLine.length()) return;
  int a = fireLine.indexOf('|'), b = fireLine.indexOf('|', a + 1), c = fireLine.indexOf('|', b + 1);
  String cmd = schedCommand(fireLine.substring(b + 1, c), fireLine.substring(c + 1));
  Serial.printf("[SCHED] Firing: %s\n", cmd.c_str());
  if (cmd.length()) {
    processCommand(cmd, "");
    if (schedScanBusy()) schedMarkRunning(fireLine.substring(b + 1, c), fireLine.substring(c + 1));
  }
}

void sendMeshCommand(const String &command) {
    if (!meshEnabled) return;
    
    bool sent = sendToSerial1(command, true);
    if (sent) {
        Serial.printf("[MESH] Command sent: %s\n", command.c_str());
    } else {
        Serial.printf("[MESH] Command failed: %s\n", command.c_str());
    }
}

void setNodeId(const String &id) {
    std::lock_guard<std::recursive_mutex> cmdLock(g_cmdMutex);
    nodeId = id;
    nodeId.toUpperCase();
    prefs.putString("nodeId", nodeId);
    Serial.printf("[MESH] Node ID set to: %s\n", nodeId.c_str());
}

String getNodeId() {
    return nodeId;
}

static bool meshIsNodeIdToken(const String &t) {
    if (t.length() < 2 || t.length() > 5) return false;
    for (size_t i = 0; i < t.length(); i++) {
        char c = t.charAt(i);
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
    }
    return true;
}

void meshSplitSender(const String &line, String &sender, String &payload) {
    sender = "";
    payload = line;
    int p = payload.indexOf(": ");
    if (p < 0) return;
    if (p == 0) { payload = payload.substring(2); return; }
    String first = payload.substring(0, p);
    String rest = payload.substring(p + 2);
    if (meshIsNodeIdToken(first)) {
        sender = first;
        payload = rest;
        return;
    }
    int q = rest.indexOf(": ");
    if (q > 0 && meshIsNodeIdToken(rest.substring(0, q))) {
        sender = rest.substring(0, q);
        payload = rest.substring(q + 2);
        return;
    }
    sender = first;
    payload = rest;
}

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

static std::map<String, MeshFleetEntry> meshFleet;
static bool s_fleetRosterDirty = false;
static SemaphoreHandle_t meshFleetMutex = nullptr;
static const uint32_t MESH_FLEET_TIMEOUT_MS = 900000;
static const uint32_t MESH_FLEET_ALIVE_MS   = 120000;
static const size_t   MESH_FLEET_MAX        = 48;

static void meshFleetPruneLocked() {
    uint32_t now = millis();
    for (auto it = meshFleet.begin(); it != meshFleet.end(); ) {
        if (!it->second.isNode && (now - it->second.lastHeard) > MESH_FLEET_TIMEOUT_MS) it = meshFleet.erase(it);
        else ++it;
    }
    while (meshFleet.size() > MESH_FLEET_MAX) {
        auto oldest = std::min_element(meshFleet.begin(), meshFleet.end(),
            [now](const std::pair<const String, MeshFleetEntry> &a,
                  const std::pair<const String, MeshFleetEntry> &b) {
                if (a.second.isNode != b.second.isNode) return !a.second.isNode;
                return (now - a.second.lastHeard) > (now - b.second.lastHeard);
            });
        if (oldest == meshFleet.end()) break;
        if (oldest->second.isNode) s_fleetRosterDirty = true;
        meshFleet.erase(oldest);
    }
}

static String meshFleetField(const String &payload, const char *key) {
    int idx = payload.indexOf(key);
    if (idx < 0) return "";
    int start = idx + strlen(key);
    int end = payload.indexOf(' ', start);
    if (end < 0) end = payload.length();
    return payload.substring(start, end);
}

static String meshFleetSanitize(const String &in, size_t maxLen) {
    String out;
    for (size_t i = 0; i < in.length() && out.length() < maxLen; i++) {
        char c = in[i];
        if (c == '"' || c == '\\') continue;
        if (c >= 32 && c <= 126) out += c;
    }
    return out;
}

void meshFleetObserve(const String &sender, const String &payload, bool direct) {
    if (sender.length() == 0) return;
    if (sender == getNodeId()) return;
    String label = meshFleetSanitize(sender, 24);
    if (label.length() == 0) return;
    if (meshFleetMutex == nullptr) meshFleetMutex = xSemaphoreCreateMutex();
    if (!meshFleetMutex || xSemaphoreTake(meshFleetMutex, pdMS_TO_TICKS(20)) != pdTRUE) return;

    MeshFleetEntry &e = meshFleet[label];
    uint32_t now = millis();
    if (e.label.length() == 0) {
        e.label = label;
        e.isNode = meshIsNodeIdToken(label);
        e.firstHeard = now;
        if (e.isNode) s_fleetRosterDirty = true;
    }
    e.lastHeard = now;
    if (direct) e.lastDirect = now;
    e.msgs++;
    e.lastMsg = meshFleetSanitize(payload, 96);
    if (payload.startsWith("@")) e.ctrl = true;

    String v = meshFleetField(payload, "TYPE:");
    if (v.length()) e.type = meshFleetSanitize(v, 12);
    else if (payload.indexOf("RADAR:") >= 0) e.type = "RADAR";
    else if (e.type.length() == 0 && e.isNode) e.type = "DIGI";

    v = meshFleetField(payload, "Mode:");
    if (v.length()) e.mode = meshFleetSanitize(v, 12);
    v = meshFleetField(payload, "RADAR:");
    if (v.length()) e.mode = meshFleetSanitize(v, 12);
    v = meshFleetField(payload, "Scan:");
    if (!v.length()) v = meshFleetField(payload, "SCAN:");
    if (v.length()) e.scan = meshFleetSanitize(v, 8);
    v = meshFleetField(payload, "Hits:");
    if (!v.length()) v = meshFleetField(payload, "DETS:");
    if (v.length()) e.hits = (uint32_t)v.toInt();
    v = meshFleetField(payload, "ALMS:");
    if (v.length()) e.alarms = (uint32_t)v.toInt();

    v = meshFleetField(payload, "Temp:");
    if (v.length()) {
        v.replace("C", "");
        float t = v.toFloat();
        if (t != 0.0f) e.temperature = t;
    }

    v = meshFleetField(payload, "Up:");
    if (v.length()) {
        int h = 0, m = 0, s = 0;
        if (sscanf(v.c_str(), "%d:%d:%d", &h, &m, &s) == 3) e.uptime = h * 3600 + m * 60 + s;
        else e.uptime = (uint32_t)v.toInt();
    }

    v = meshFleetField(payload, "HDOP=");
    if (!v.length()) v = meshFleetField(payload, "HDOP:");
    if (v.length()) e.hdop = v.toFloat();

    v = meshFleetField(payload, "GPS:");
    if (!v.length()) v = meshFleetField(payload, "GPS=");
    int comma = v.indexOf(',');
    if (comma > 0) {
        double plat = v.substring(0, comma).toDouble();
        double plon = v.substring(comma + 1).toDouble();
        if (plat != 0.0 || plon != 0.0) {
            e.lat = plat;
            e.lon = plon;
            e.hasPos = true;
        }
    }

    meshFleetPruneLocked();
    xSemaphoreGive(meshFleetMutex);
}

String meshFleetJson() {
    std::vector<MeshFleetEntry> snapshot;
    uint32_t now = millis();
    if (meshFleetMutex && xSemaphoreTake(meshFleetMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        meshFleetPruneLocked();
        snapshot.reserve(meshFleet.size());
        for (const auto &kv : meshFleet) snapshot.push_back(kv.second);
        xSemaphoreGive(meshFleetMutex);
    }

    String peers = "";
    String radios = "";
    for (const auto &e : snapshot) {
        uint32_t age = now - e.lastHeard;
        String row = "{\"id\":\"" + e.label + "\"";
        row += ",\"age_ms\":" + String(age);
        row += ",\"alive\":" + String(age < MESH_FLEET_ALIVE_MS ? "true" : "false");
        row += ",\"msgs\":" + String(e.msgs);
        row += ",\"first_ms\":" + String(now - e.firstHeard);
        row += ",\"last\":\"" + e.lastMsg + "\"";
        if (e.isNode) {
            row += ",\"type\":\"" + (e.type.length() ? e.type : String("DIGI")) + "\"";
            row += ",\"mode\":\"" + e.mode + "\"";
            row += ",\"scan\":\"" + e.scan + "\"";
            row += ",\"hits\":" + String(e.hits);
            if (e.alarms) row += ",\"alms\":" + String(e.alarms);
            row += ",\"uptime\":" + String(e.uptime);
            row += ",\"temp\":" + String(e.temperature, 1);
            row += ",\"gps\":" + String(e.hasPos ? "true" : "false");
            if (e.hasPos) {
                row += ",\"lat\":" + String(e.lat, 6);
                row += ",\"lon\":" + String(e.lon, 6);
                row += ",\"hdop\":" + String(e.hdop, 1);
            }
        } else {
            row += ",\"ctrl\":" + String(e.ctrl ? "true" : "false");
        }
        row += "}";
        if (e.isNode) {
            if (peers.length()) peers += ",";
            peers += row;
        } else {
            if (radios.length()) radios += ",";
            radios += row;
        }
    }
    String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" : (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";
    String self = "{\"id\":\"" + getNodeId() + "\",\"self\":true";
    self += ",\"age_ms\":0,\"alive\":true";
    self += ",\"msgs\":0,\"first_ms\":" + String(millis());
    self += ",\"type\":\"DIGI\"";
    self += ",\"mode\":\"" + modeStr + "\"";
    self += ",\"scan\":\"" + String(scanStateText()) + "\"";
    self += ",\"hits\":" + String(totalHits.load());
    self += ",\"uptime\":" + String(millis() / 1000);
    self += ",\"temp\":" + String(temperatureRead(), 1);
    self += ",\"gps\":" + String(gpsValid ? "true" : "false");
    if (gpsValid) {
        self += ",\"lat\":" + String(gpsLat, 6);
        self += ",\"lon\":" + String(gpsLon, 6);
        self += ",\"hdop\":" + String(gps.hdop.isValid() ? gps.hdop.hdop() : 99.9, 1);
    }
    self += "}";
    if (peers.length()) peers = self + "," + peers;
    else peers = self;

    return "{\"node\":\"" + getNodeId() + "\",\"peers\":[" + peers + "],\"radios\":[" + radios + "]}";
}

int fleetSend(String node, String cmd, String &msg) {
  node.trim();
  node.toUpperCase();
  cmd.trim();
  cmd = meshExpandCommand(cmd);
  bool nodeOk = node.length() >= 2 && node.length() <= 5 && node != getNodeId();
  for (size_t i = 0; nodeOk && i < node.length(); i++) nodeOk = isalnum((unsigned char)node[i]);
  if (!nodeOk) { msg = "Bad node ID"; return 400; }
  static const char *const kAllowed[] = {"SCHED_ADD:", "SCHED_LIST", "SCHED_DEL:", "DEVICE_SCAN_START:", "SCAN_START:",
                                          "STOP", "STATUS", "CAMPAIGN_START:", "CAMPAIGN_STOP", "CAMPAIGN_STATUS",
                                          "BLE_CLASSIFY:", "CALIBRATE:", "CALIBRATE_RESET"};
  bool cmdOk = false;
  for (const char *p : kAllowed) {
    size_t n = strlen(p);
    if (p[n - 1] == ':' ? cmd.startsWith(p) : cmd == p) { cmdOk = true; break; }
  }
  String line = getNodeId() + ": @" + node + " " + cmd;
  for (size_t i = 0; cmdOk && i < line.length(); i++) cmdOk = line[i] >= 32 && line[i] <= 126;
  if (!cmdOk) { msg = "Command not allowed"; return 400; }
  const int lineCap = g_meshcoreTransport ? (int)meshcoreTextCap() : MAX_MESH_SIZE;
  if ((int)line.length() > lineCap) { msg = "Too long for one mesh message"; return 413; }
  if (!sendToSerial1(line, true)) { msg = "Mesh busy - retry"; return 503; }
  fleetNoteSent(node, cmd);
  msg = "Sent to " + node;
  return 200;
}

static fleet::State *s_fleetState = nullptr;
static std::mutex s_fleetMtx;

static uint32_t fleetRand() { return esp_random(); }
static void fleetSelf(char out[fleet::kIdLen]) { snprintf(out, fleet::kIdLen, "%s", getNodeId().c_str()); }
static size_t fleetLineCap() { return g_meshcoreTransport ? (size_t)meshcoreTextCap() : (size_t)MAX_MESH_SIZE; }

static size_t fleetExpected(char out[][fleet::kIdLen], size_t max, uint32_t withinMs) {
    size_t n = 0;
    const uint32_t now = millis();
    if (!meshFleetMutex || xSemaphoreTake(meshFleetMutex, pdMS_TO_TICKS(50)) != pdTRUE) return 0;
    for (const auto &kv : meshFleet) {
        const MeshFleetEntry &e = kv.second;
        if (n == max) break;
        if (!e.isNode || e.type == "RADAR" || !e.lastDirect || (now - e.lastDirect) > withinMs) continue;
        snprintf(out[n++], fleet::kIdLen, "%s", e.label.c_str());
    }
    xSemaphoreGive(meshFleetMutex);
    return n;
}

static void fleetRosterLoad() {
    String s = prefs.getString("fleetNodes", "");
    if (!s.length()) return;
    if (meshFleetMutex == nullptr) meshFleetMutex = xSemaphoreCreateMutex();
    if (!meshFleetMutex || xSemaphoreTake(meshFleetMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    const uint32_t now = millis();
    const time_t epoch = getRTCEpoch();
    int p = 0;
    size_t loaded = 0;
    while (p < (int)s.length() && meshFleet.size() < MESH_FLEET_MAX) {
        int end = s.indexOf(';', p);
        if (end < 0) end = s.length();
        String rec = s.substring(p, end);
        p = end + 1;
        int a = rec.indexOf(','), b = rec.indexOf(',', a + 1);
        if (a <= 0 || b <= a) continue;
        String id = rec.substring(0, a);
        if (!meshIsNodeIdToken(id) || id == getNodeId() || meshFleet.count(id)) continue;
        uint32_t ageMs = 86400000u;
        long seen = rec.substring(b + 1).toInt();
        if (epoch > 1609459200 && seen > 1609459200 && seen <= epoch && (epoch - seen) < 3456000) ageMs = (uint32_t)(epoch - seen) * 1000u;
        MeshFleetEntry &e = meshFleet[id];
        e.label = id;
        e.isNode = true;
        e.type = meshFleetSanitize(rec.substring(a + 1, b), 12);
        e.firstHeard = now - ageMs;
        e.lastHeard = now - ageMs;
        loaded++;
    }
    xSemaphoreGive(meshFleetMutex);
    Serial.printf("[FLEET] Known nodes loaded: %u\n", (unsigned)loaded);
}

static void fleetRosterSave(uint32_t now) {
    static uint32_t s_savedMs = 0;
    static bool s_saved = false;
    const bool due = s_fleetRosterDirty ? (!s_saved || (now - s_savedMs) >= 60000) : (s_saved && (now - s_savedMs) >= 1800000);
    if (!due || !meshFleetMutex || xSemaphoreTake(meshFleetMutex, pdMS_TO_TICKS(20)) != pdTRUE) return;
    const time_t epoch = getRTCEpoch();
    String s;
    for (const auto &kv : meshFleet) {
        const MeshFleetEntry &e = kv.second;
        if (!e.isNode) continue;
        const long seen = epoch > 1609459200 ? (long)(epoch - (time_t)((now - e.lastHeard) / 1000u)) : 0;
        if (s.length()) s += ";";
        s += e.label + "," + (e.type.length() ? e.type : String("DIGI")) + "," + String(seen);
    }
    s_fleetRosterDirty = false;
    xSemaphoreGive(meshFleetMutex);
    prefs.putString("fleetNodes", s);
    s_savedMs = now;
    s_saved = true;
}

void fleetRelayInit() {
    fleetRosterLoad();
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    if (s_fleetState) return;
    void *mem = heap_caps_malloc(sizeof(fleet::State), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!mem) {
        Serial.printf("[FLEET] No PSRAM for the command log (%u bytes); relay and catch-up off\n", (unsigned)sizeof(fleet::State));
        return;
    }
    s_fleetState = static_cast<fleet::State *>(mem);
    fleet::begin(s_fleetState, fleet::Hooks{fleetRand, fleetSelf, fleetLineCap, fleetExpected});
    Serial.printf("[FLEET] Command log ready (%u bytes PSRAM)\n", (unsigned)sizeof(fleet::State));
}

bool fleetUnwrapReply(String &sender, String &payload) {
    if (!meshIsNodeIdToken(sender)) return false;
    const int p = payload.indexOf(": ");
    if (p < 2 || p > 5) return false;
    const String inner = payload.substring(0, p);
    if (!meshIsNodeIdToken(inner) || inner == sender || inner == getNodeId()) return false;
    const String rest = payload.substring(p + 2);
    if (!fleet::replyPrefixOf(rest.c_str())) return false;
    sender = inner;
    payload = rest;
    return true;
}

void fleetObserveReply(const String &sender, const String &payload, bool viaRelay) {
    if (!meshIsNodeIdToken(sender) || sender == getNodeId()) return;
    const uint32_t now = millis();
    char relay[fleet::kLineLen];
    bool doRelay;
    {
        std::lock_guard<std::mutex> lk(s_fleetMtx);
        doRelay = fleet::relayData(sender.c_str(), payload.c_str(), viaRelay, now, relay, sizeof(relay));
    }
    if (doRelay) {
        const bool ok = meshEnqueuePrio(String(relay), PRIO_BULK);
        Serial.printf("[FLEET] %s %s data for the origin: %.40s\n", ok ? "Relaying" : "Queue full, not relaying",
                      sender.c_str(), payload.c_str());
    }
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    fleet::onReply(sender.c_str(), payload.c_str(), viaRelay, now);
}

static bool fleetCommandHeard(const String &origin, const String &target, const String &cmd, const char *relayTag, uint8_t hops) {
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    return fleet::onCommand(origin.c_str(), target.c_str(), cmd.c_str(), relayTag, hops, millis());
}

static void fleetDevTick(uint32_t now);
static void fleetDevCommanded(const String &target, const String &cmd);

void fleetNoteSent(const String &target, const String &cmd) {
    if (!fleet::relayable(cmd.c_str())) return;
    fleetDevCommanded(target, cmd);
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    fleet::onSent(target.c_str(), cmd.c_str(), millis());
}

static void fleetOnWhat(const String &prefix) {
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    fleet::onWhat(prefix.c_str(), millis());
}

void fleetRelayTick() {
    static uint32_t s_lastMs = 0;
    const uint32_t now = millis();
    if (now - s_lastMs < 250) return;
    s_lastMs = now;
    fleetRosterSave(now);
    if (!meshEnabled) return;
    fleetDevTick(now);
    char line[fleet::kLineLen];
    int h;
    {
        std::lock_guard<std::mutex> lk(s_fleetMtx);
        h = fleet::nextLine(line, sizeof(line), now);
    }
    if (h < 0) return;
    const bool ok = sendToSerial1(String(line), true);
    Serial.printf("[FLEET] %s: %s\n", ok ? "Sent" : "Send failed, will retry", line);
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    fleet::sendResult(h, ok, millis());
}

static fleetdev::Table s_fdev;
static std::mutex s_fdevMtx;
static bool s_fdevAllocTried = false;
static constexpr size_t FLEET_DEV_CAP = 1024;

static int fleetDevLine(const fleetdev::Dev &d, char *buf, size_t cap) {
    int n = snprintf(buf, cap, "FLEET %s %02X:%02X:%02X:%02X:%02X:%02X CH=%u SEEN=", d.ble ? "BLE" : "WiFi", d.mac[0],
                     d.mac[1], d.mac[2], d.mac[3], d.mac[4], d.mac[5], (unsigned)d.ch);
    for (uint8_t i = 0; i < d.nBy && n > 0 && (size_t)n < cap; i++) {
        const float m = estimateRangeM(d.by[i].rssi, !d.ble);
        n += snprintf(buf + n, cap - n, "%s%s:%d:%.1f", i ? ";" : "", d.by[i].node, (int)d.by[i].rssi, m < 0 ? 0.0f : m);
    }
    if (d.name[0] && n > 0 && (size_t)n < cap) n += snprintf(buf + n, cap - n, " N:%s", d.name);
    return (n > 0 && (size_t)n < cap) ? n : (int)strnlen(buf, cap);
}

static void fleetDevRow(const fleetdev::Row &r, void *) {
    if (!s_fdevAllocTried) {
        s_fdevAllocTried = true;
        auto *st = static_cast<fleetdev::Dev *>(cacheHeapAlloc(FLEET_DEV_CAP * sizeof(fleetdev::Dev)));
        s_fdev.devs = st;
        s_fdev.cap = st ? FLEET_DEV_CAP : 0;
        Serial.printf("[FLEET DEV] Table %s: %u devices, %u bytes\n", st ? "ready" : "alloc failed",
                      (unsigned)s_fdev.cap, (unsigned)(FLEET_DEV_CAP * sizeof(fleetdev::Dev)));
    }
    const fleetdev::Dev *d = nullptr;
    const uint8_t res = fleetdev::note(s_fdev, r, millis(), &d);
    if (!d || res == fleetdev::NOTE_SAME) return;
    const float m = estimateRangeM(r.rssi, !r.ble);
    if (res == fleetdev::NOTE_NEW_DEV) {
        Serial.printf("[FLEET DEV] %s saw %s %02X:%02X:%02X:%02X:%02X:%02X %d dBm ~%.1f m%s%s, new (%u devices)\n", r.node,
                      r.ble ? "BLE" : "WiFi", r.mac[0], r.mac[1], r.mac[2], r.mac[3], r.mac[4], r.mac[5], (int)r.rssi,
                      m < 0 ? 0.0f : m, r.name[0] ? " " : "", r.name, (unsigned)s_fdev.n);
        return;
    }
    char where[96] = "";
    int w = 0;
    for (uint8_t i = 0; i < d->nBy && w >= 0 && (size_t)w < sizeof(where); i++) {
        if (strcmp(d->by[i].node, r.node) == 0) continue;
        w += snprintf(where + w, sizeof(where) - w, "%s%s %d", w ? ", " : "", d->by[i].node, (int)d->by[i].rssi);
    }
    Serial.printf("[FLEET DEV] %s saw %s %02X:%02X:%02X:%02X:%02X:%02X %d dBm ~%.1f m, also seen by %s (%u nodes)\n",
                  r.node, r.ble ? "BLE" : "WiFi", r.mac[0], r.mac[1], r.mac[2], r.mac[3], r.mac[4], r.mac[5],
                  (int)r.rssi, m < 0 ? 0.0f : m, where, (unsigned)d->nBy);
}

void fleetDevHeard(const String &line) {
    const uint32_t now = millis();
    std::lock_guard<std::mutex> lk(s_fdevMtx);
    snprintf(s_fdev.self, sizeof(s_fdev.self), "%s", getNodeId().c_str());
    char node[fleetdev::kIdLen];
    const uint8_t ctl = fleetdev::control(s_fdev, line.c_str(), now, node);
    if (ctl == fleetdev::CTL_STARTED) return;
    if (ctl == fleetdev::CTL_DONE) {
        Serial.printf("[FLEET DEV] %s finished its scan\n", node);
        return;
    }
    fleetdev::parse(s_fdev, line.c_str(), now, fleetDevRow, nullptr);
}

static void fleetDevCommanded(const String &target, const String &cmd) {
    std::lock_guard<std::mutex> lk(s_fdevMtx);
    if (!s_fdev.askNo) s_fdev.askNo = (uint16_t)(esp_random() % 9000 + 1);
    snprintf(s_fdev.self, sizeof(s_fdev.self), "%s", getNodeId().c_str());
    fleetdev::commanded(s_fdev, target.c_str(), cmd.c_str(), millis());
}

static void fleetDevTick(uint32_t now) {
    fleetdev::Ask a;
    uint8_t res;
    {
        std::lock_guard<std::mutex> lk(s_fdevMtx);
        res = fleetdev::nextAsk(s_fdev, now, a);
    }
    if (res == fleetdev::ASK_COMPLETE) {
        Serial.printf("[FLEET DEV] %s scan complete: %u/%u frames, %u rows\n", a.node, (unsigned)a.frames,
                      (unsigned)a.frames, (unsigned)a.rows);
    } else if (res == fleetdev::ASK_GAVE_UP) {
        Serial.printf("[FLEET DEV] %s scan incomplete: %u of %u frames never arrived, %u rows\n", a.node,
                      (unsigned)a.missing, (unsigned)a.frames, (unsigned)a.rows);
    } else if (res == fleetdev::ASK_SEND) {
        const String line = getNodeId() + ": @" + a.node + " " + a.cmd;
        const bool ok = sendToSerial1(line, true);
        if (ok) fleetNoteSent(a.node, a.cmd);
        Serial.printf("[FLEET DEV] %s missing %u of %u frames, %s: %s\n", a.node, (unsigned)a.missing,
                      (unsigned)a.frames, ok ? "asked again" : "send failed", a.cmd);
    }
}

void fleetDevForEach(void (*emit)(const char *line, void *ctx), void *ctx) {
    std::lock_guard<std::mutex> lk(s_fdevMtx);
    if (!s_fdev.n) return;
    char buf[192];
    snprintf(buf, sizeof(buf), "--- Fleet devices: %u from %u nodes ---", (unsigned)s_fdev.n,
             (unsigned)fleetdev::nodeCount(s_fdev));
    emit(buf, ctx);
    for (size_t i = 0; i < s_fdev.n; i++) {
        fleetDevLine(s_fdev.devs[i], buf, sizeof(buf));
        emit(buf, ctx);
    }
}

String fleetCmdsJson() {
    const size_t cap = fleet::kMaxCmds * 1024 + 4;
    char *buf = static_cast<char *>(heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!buf) return "[]";
    size_t n;
    {
        std::lock_guard<std::mutex> lk(s_fleetMtx);
        n = fleet::json(buf, cap, millis());
    }
    String out = n ? String(buf) : String("[]");
    heap_caps_free(buf);
    return out;
}

void processMeshMessage(const String &message, bool fromRadio) {
    if (message.length() == 0 || message.length() > MAX_MESH_SIZE) return;
    std::lock_guard<std::recursive_mutex> cmdLock(g_cmdMutex);

    String cleanMessage = "";
    for (size_t i = 0; i < message.length(); i++) {
        char c = message[i];
        if (c >= 32 && c <= 126) cleanMessage += c;
    }
    if (cleanMessage.length() == 0) return;
    if (cleanMessage.startsWith("[")) return;

    String sendingNode, content;
    meshSplitSender(cleanMessage, sendingNode, content);
    {
        const int q = content.indexOf(": @");
        if (q >= 2 && q <= 5 && meshIsNodeIdToken(content.substring(0, q))) {
            sendingNode = content.substring(0, q);
            content = content.substring(q + 2);
        }
    }
    const bool haveSender = sendingNode.length() > 0;
    if (haveSender && sendingNode == getNodeId()) return;

    Serial.printf("[MESH] Processing message: '%s'\n", meshRedactSecrets(cleanMessage).c_str());

    if (haveSender && content.startsWith("CSI_PEER:")) {
        uint8_t pm[6];
        if (parseMac6(content.substring(9), pm) && csiAddPeerMac(pm)) csiAnnouncePeer();
        return;
    }

    if (haveSender && content == "TRI_START_ACK" && (triangulationActive || triangulationInitiator)) {
        reportingSchedule.addNode(sendingNode);
    }

    // Handle TRI_START_ACK from child nodes (coordinator only)
    if (haveSender && triangulationInitiator) {

        if (content == "TRI_START_ACK") {
            Serial.printf("[TRIANGULATE] ACK received from %s\n", sendingNode.c_str());
            {
                std::lock_guard<std::mutex> lock(triangulationMutex);
                auto ackIt = std::find_if(triangulateAcks.begin(), triangulateAcks.end(),
                    [&](const TriangulateAckInfo& a) { return a.nodeId == sendingNode; });
                if (ackIt != triangulateAcks.end()) {
                    ackIt->ackTimestamp = millis();
                } else if (triangulateAcks.size() < MAX_ACK_INFO) {
                    TriangulateAckInfo newAck;
                    newAck.nodeId = sendingNode;
                    newAck.ackTimestamp = millis();
                    newAck.reportReceived = false;  // Will be set to true when data arrives
                    newAck.reportTimestamp = 0;
                    triangulateAcks.push_back(newAck);

                    // Register node in reporting schedule to assign time slot
                    reportingSchedule.addNode(sendingNode);

                    Serial.printf("[TRIANGULATE] Node %s added to ACK tracking (%d total nodes)\n",
                                 sendingNode.c_str(), triangulateAcks.size());
                }
            }
        }

    }

    // Process T_D messages during active triangulation OR while waiting for final reports
    if (haveSender && !triangulationInitiator && (content.startsWith("T_F:") || content.startsWith("T_C:")))
        triangulationNoteResult(sendingNode, content);
    if ((triangulationActive || waitingForFinalReports) && haveSender) {
        // T_D from child nodes
        if (content.startsWith("T_D:")) {
            String payload = content.substring(5);  // Skip "T_D: " entirely
            Serial.printf("[T_D_DEBUG] Sender=%s Payload='%s'\n", sendingNode.c_str(), payload.c_str());

            int macEnd = payload.indexOf(' ');
            if (macEnd > 0) {
                String reportedMac = payload.substring(0, macEnd);
                uint8_t mac[6];
                
                if (parseMac6(reportedMac, mac) && triangulationTargetMatches(mac)) {
                    int hitsIdx = payload.indexOf("Hits=");
                    int rssiIdx = payload.indexOf("RSSI:");
                    int gpsIdx = payload.indexOf("GPS=");
                    int hdopIdx = payload.indexOf("HDOP=");

                    if (rssiIdx > 0) {
                        int hits = -1;  // -1 means no Hits field present, keep existing value
                        if (hitsIdx > 0) {
                            hits = payload.substring(hitsIdx + 5, payload.indexOf(' ', hitsIdx)).toInt();
                        }

                        int rssiEnd = payload.length();
                        int spaceAfterRssi = payload.indexOf(' ', rssiIdx + 5);
                        if (spaceAfterRssi > 0) rssiEnd = spaceAfterRssi;

                        int rangeIdx = payload.indexOf("Range:", rssiIdx);
                        if (rangeIdx > 0 && rangeIdx < rssiEnd) {
                            rssiEnd = rangeIdx - 1;
                        }

                        int8_t rssi = payload.substring(rssiIdx + 5, rssiEnd).toInt();

                        // Grab device type right from payload
                        bool isBLE = false;
                        int typeIdx = payload.indexOf("Type:");
                        if (typeIdx > 0) {
                            int typeEnd = payload.indexOf(' ', typeIdx + 5);
                            if (typeEnd < 0) typeEnd = payload.length();
                            String typeStr = payload.substring(typeIdx + 5, typeEnd);
                            typeStr.trim();
                            isBLE = (typeStr == "BLE");
                        }

                        float lat = 0.0, lon = 0.0, hdop = 99.9;
                        bool hasGPS = false;

                        if (gpsIdx > 0) {
                            int commaIdx = payload.indexOf(',', gpsIdx);
                            if (commaIdx > 0) {
                                lat = payload.substring(gpsIdx + 4, commaIdx).toFloat();
                                int spaceAfterLon = payload.indexOf(' ', commaIdx);
                                lon = payload.substring(commaIdx + 1, spaceAfterLon > 0 ? spaceAfterLon : payload.length()).toFloat();
                                hasGPS = true;

                                if (hdopIdx > 0) {
                                    hdop = payload.substring(hdopIdx + 5).toFloat();
                                }
                            }
                        }

                        reportingSchedule.addNode(sendingNode);
                        reportingSchedule.markReportReceived(sendingNode);

                        {
                            std::lock_guard<std::mutex> lock(triangulationMutex);

                            auto nodeIt = std::find_if(triangulationNodes.begin(), triangulationNodes.end(),
                                [&](const TriangulationNode& n) { return n.nodeId == sendingNode; });

                            if (nodeIt != triangulationNodes.end()) {
                                updateNodeRSSI(*nodeIt, rssi);
                                if (hits >= 0) {
                                    nodeIt->hitCount = hits;
                                }
                                nodeIt->isBLE = isBLE;
                                if (hasGPS) {
                                    if (!nodeIt->hasGPS || nodeIt->gpsSamples == 0) {
                                        nodeIt->lat = lat; nodeIt->lon = lon; nodeIt->gpsSamples = 1;
                                    } else {
                                        if (nodeIt->gpsSamples < 65535) nodeIt->gpsSamples++;
                                        float k = 1.0f / (float)nodeIt->gpsSamples;
                                        nodeIt->lat += (lat - nodeIt->lat) * k;
                                        nodeIt->lon += (lon - nodeIt->lon) * k;
                                    }
                                    nodeIt->hasGPS = true;
                                    nodeIt->hdop = hdop;
                                }
                                nodeUpdateDistance(*nodeIt);
                                Serial.printf("[TRIANGULATE] Updated child %s: hits=%d avgRSSI=%ddBm Type=%s GPS=%s\n",
                                            sendingNode.c_str(), nodeIt->hitCount, rssi,
                                            nodeIt->isBLE ? "BLE" : "WiFi",
                                            hasGPS ? "YES" : "NO");
                            } else {
                                TriangulationNode newNode;
                                newNode.nodeId = sendingNode;
                                newNode.lat = lat;
                                newNode.lon = lon;
                                newNode.rssi = rssi;
                                newNode.hitCount = (hits >= 0) ? hits : 1;
                                newNode.hasGPS = hasGPS;
                                newNode.hdop = hdop;
                                newNode.isBLE = isBLE;
                                newNode.lastUpdate = millis();
                                initNodeKalmanFilter(newNode);
                                updateNodeRSSI(newNode, rssi);
                                nodeUpdateDistance(newNode);
                                if (triangulationNodes.size() < MAX_TRIANGULATION_NODES) {
                                    triangulationNodes.push_back(newNode);
                                    Serial.printf("[TRIANGULATE] Added child %s: hits=%d avgRSSI=%ddBm Type=%s\n",
                                                sendingNode.c_str(), hits, rssi,
                                                newNode.isBLE ? "BLE" : "WiFi");
                                } else {
                                    Serial.printf("[TRIANGULATE] Node cap (%u) reached - dropping %s\n",
                                                (unsigned)MAX_TRIANGULATION_NODES, sendingNode.c_str());
                                }
                            }

                            if (triangulationInitiator && (waitingForFinalReports || triangulationActive)) {
                                auto ackIt2 = std::find_if(triangulateAcks.begin(), triangulateAcks.end(),
                                    [&](const TriangulateAckInfo& a) { return a.nodeId == sendingNode; });
                                bool foundInAcks = (ackIt2 != triangulateAcks.end());
                                if (foundInAcks && !ackIt2->reportReceived) {
                                    ackIt2->reportReceived = true;
                                    ackIt2->reportTimestamp = millis();
                                    Serial.printf("[TRIANGULATE] Node %s marked as reported (%s data)\n",
                                                 sendingNode.c_str(), isBLE ? "BLE" : "WiFi");
                                }

                                if (!foundInAcks && triangulateAcks.size() < MAX_ACK_INFO) {
                                    TriangulateAckInfo lateAck;
                                    lateAck.nodeId = sendingNode;
                                    lateAck.ackTimestamp = millis();
                                    lateAck.reportReceived = true;  // Already have their report
                                    lateAck.reportTimestamp = millis();
                                    triangulateAcks.push_back(lateAck);

                                    // Also add to reporting schedule
                                    reportingSchedule.addNode(sendingNode);

                                    Serial.printf("[TRIANGULATE] Late T_D from node %s (ACK was lost) - added to tracking (%d total nodes)\n",
                                                 sendingNode.c_str(), triangulateAcks.size());
                                }
                            }
                        }
                    }
                }
            }
            return;  // Message processed
        }

      if (content.startsWith("Target:")) {
            int macStart = content.indexOf(' ', 7) + 1;
            int macEnd = content.indexOf(' ', macStart);
            
            if (macEnd > macStart) {
                String macStr = content.substring(macStart, macEnd);
                uint8_t mac[6];
                
                bool targetSet = triangulationTargetIsSet();

                if (!targetSet) {
                    Serial.println("[TRIANGULATE] WARNING: Target not set, ignoring report");
                    return;
                }
                
                if (parseMac6(macStr, mac) && triangulationTargetMatches(mac)) {
                    int rssiIdx = content.indexOf("RSSI:");
                    int rssi = -127;
                    if (rssiIdx > 0) {
                        int rssiEnd = content.indexOf(' ', rssiIdx + 5);
                        if (rssiEnd < 0) rssiEnd = content.length();
                        rssi = content.substring(rssiIdx + 5, rssiEnd).toInt();
                    }

                    float lat = 0, lon = 0;
                    bool hasGPS = false;
                    float hdop = 99.9;
                    int gpsIdx = content.indexOf("GPS=");
                    if (gpsIdx > 0) {
                        int commaIdx = content.indexOf(',', gpsIdx);
                        if (commaIdx > 0) {
                            lat = content.substring(gpsIdx + 4, commaIdx).toFloat();
                            
                            int hdopIdx = content.indexOf("HDOP=", commaIdx);
                            int lonEnd;
                            if (hdopIdx > 0) {
                                lonEnd = hdopIdx - 1;
                            } else {
                                lonEnd = content.indexOf(' ', commaIdx);
                                if (lonEnd < 0) lonEnd = content.length();
                            }
                            
                            lon = content.substring(commaIdx + 1, lonEnd).toFloat();
                            
                            if (hdopIdx > 0) {
                                int hdopEnd = content.indexOf(' ', hdopIdx);
                                if (hdopEnd < 0) hdopEnd = content.length();
                                hdop = content.substring(hdopIdx + 5, hdopEnd).toFloat();
                            }
                            
                            hasGPS = true;
                        }
                    }

                    bool isBLE = false;
                    int typeIdx = content.indexOf("Type:");
                    if (typeIdx > 0) {
                        int typeEnd = content.indexOf(' ', typeIdx + 5);
                        if (typeEnd < 0) typeEnd = content.length();
                        String typeStr = content.substring(typeIdx + 5, typeEnd);
                        typeStr.trim();
                        isBLE = (typeStr == "BLE");
                    }

                    {
                    std::lock_guard<std::mutex> lock(triangulationMutex);
                    auto nodeIt2 = std::find_if(triangulationNodes.begin(), triangulationNodes.end(),
                        [&](const TriangulationNode& n) { return n.nodeId == sendingNode; });

                    if (nodeIt2 != triangulationNodes.end()) {
                        updateNodeRSSI(*nodeIt2, rssi);
                        nodeIt2->hitCount++;
                        nodeIt2->isBLE = isBLE;
                        if (hasGPS) {
                            nodeIt2->lat = lat;
                            nodeIt2->lon = lon;
                            nodeIt2->hasGPS = true;
                        }
                        nodeUpdateDistance(*nodeIt2);
                        Serial.printf("[TRIANGULATE] Updated %s: RSSI=%d->%.1f Type=%s dist=%.1fm Q=%.2f\n",
                                    sendingNode.c_str(), rssi, nodeIt2->filteredRssi,
                                    nodeIt2->isBLE ? "BLE" : "WiFi",
                                    nodeIt2->distanceEstimate, nodeIt2->signalQuality);
                    } else {
                      TriangulationNode newNode;
                      newNode.nodeId = sendingNode;
                      newNode.lat = lat;
                      newNode.lon = lon;
                      newNode.hdop = hdop;
                      newNode.rssi = rssi;
                      newNode.hitCount = 1;
                      newNode.hasGPS = hasGPS;
                      newNode.isBLE = isBLE;
                      newNode.lastUpdate = millis();
                      initNodeKalmanFilter(newNode);
                      updateNodeRSSI(newNode, rssi);
                      nodeUpdateDistance(newNode);
                      if (triangulationNodes.size() < MAX_TRIANGULATION_NODES) {
                          triangulationNodes.push_back(newNode);
                          Serial.printf("[TRIANGULATE] New node %s: RSSI=%d dist=%.1fm\n",
                                    sendingNode.c_str(), rssi, newNode.distanceEstimate);
                      }
                  }
                  }
                }
            }
        }


        if (content.startsWith("T_F:")) {
            // Parse: MAC=XX:XX:XX:XX:XX:XX GPS=lat,lon CONF=85.5 UNC=12.3
            String payload = content.substring(4);

            int gpsIdx = payload.indexOf("GPS=");
            int confIdx = payload.indexOf("CONF=");
            int uncIdx = payload.indexOf("UNC=");

            if (gpsIdx > 0 && confIdx > 0 && uncIdx > 0) {
                String gpsStr = payload.substring(gpsIdx + 4, confIdx - 1);
                int comma = gpsStr.indexOf(',');
                {
                    std::lock_guard<std::mutex> lock(triangulationMutex);
                    if (comma > 0) {
                        apFinalResult.latitude = gpsStr.substring(0, comma).toFloat();
                        apFinalResult.longitude = gpsStr.substring(comma + 1).toFloat();
                    }
                    apFinalResult.confidence = payload.substring(confIdx + 5, uncIdx - 1).toFloat() / 100.0;
                    apFinalResult.uncertainty = payload.substring(uncIdx + 4).toFloat();
                    apFinalResult.hasResult = true;
                    apFinalResult.timestamp = millis();
                    apFinalResult.coordinatorNodeId = sendingNode;  // Store which node sent the final result
                }

                Serial.printf("[TRIANGULATE] Received coordinator final result from %s: %.6f,%.6f conf=%.1f%% unc=%.1fm\n",
                            apFinalResult.coordinatorNodeId.c_str(),
                            apFinalResult.latitude,
                            apFinalResult.longitude,
                            apFinalResult.confidence * 100.0,
                            apFinalResult.uncertainty);
            }
        }

        if (content.startsWith("T_C:")) {
            // Parse and log the complete message with URL
            String payload = content.substring(4);

            int macIdx = payload.indexOf("MAC=");
            int nodesIdx = payload.indexOf("Nodes=");
            int gpsIdx = payload.indexOf("GPS=");
            int urlIdx = payload.indexOf("URL=");

            if (macIdx >= 0 && nodesIdx > 0) {
                int nodeCount = 0;
                int spaceAfterNodes = payload.indexOf(' ', nodesIdx + 6);
                if (spaceAfterNodes > 0) {
                    nodeCount = payload.substring(nodesIdx + 6, spaceAfterNodes).toInt();
                } else {
                    nodeCount = payload.substring(nodesIdx + 6).toInt();
                }

                String logMsg = "[TRIANGULATE] Complete from " + sendingNode + ": " + String(nodeCount) + " nodes";

                if (gpsIdx > 0) {
                    int gpsEnd = payload.length();
                    if (urlIdx > gpsIdx) {
                        gpsEnd = payload.indexOf(' ', gpsIdx);
                        if (gpsEnd < 0 || gpsEnd > urlIdx) gpsEnd = urlIdx - 1;
                    }
                    String gpsStr = payload.substring(gpsIdx + 4, gpsEnd);
                    logMsg += ", GPS=" + gpsStr;
                }

                if (urlIdx > 0) {
                    String urlStr = payload.substring(urlIdx + 4);
                    logMsg += ", URL=" + urlStr;
                }

                Serial.println(logMsg);
            }
        }

        if (content.startsWith("TIME_SYNC_REQ:")) {
          int firstColon = content.indexOf(':', 14);
          if (firstColon > 0) {
              int secondColon = content.indexOf(':', firstColon + 1);
              if (secondColon > 0) {
                  int thirdColon = content.indexOf(':', secondColon + 1);
                  if (thirdColon > 0) {
                      time_t theirTime = strtoul(content.substring(14, firstColon).c_str(), nullptr, 10);
                      uint32_t theirMicros = strtoul(content.substring(secondColon + 1, thirdColon).c_str(), nullptr, 10);

                      handleTimeSyncResponse(sendingNode, theirTime, theirMicros);
                      
                      time_t myTime = getRTCEpoch();
                      int64_t myMicros = getCorrectedMicroseconds();
                      uint16_t mySubsec = (myMicros % 1000000) / 10000;
                      
                      String response = getNodeId() + ": TIME_SYNC_RESP:" + 
                                      String((unsigned long)myTime) + ":" + 
                                      String(mySubsec) + ":" +
                                      String((unsigned long)(myMicros & 0xFFFFFFFF)) + ":" +
                                      String(0);
                      sendToSerial1(response, false);
                  }
              }
          }
      }
        
      if (content.startsWith("TIME_SYNC_RESP:")) {
        int firstColon = content.indexOf(':', 15);
        if (firstColon > 0) {
            int secondColon = content.indexOf(':', firstColon + 1);
            if (secondColon > 0) {
                time_t theirTime = strtoul(content.substring(15, firstColon).c_str(), nullptr, 10);
                uint32_t theirMicros = strtoul(content.substring(secondColon + 1).c_str(), nullptr, 10);

                handleTimeSyncResponse(sendingNode, theirTime, theirMicros);
            }
        }
      }
    }    

    if (haveSender && content.startsWith("FLEET_CMD:")) {
        if (!fromRadio) return;
        char tag[fleet::kTagLen], tgt[fleet::kIdLen], cmd[fleet::kCmdLen];
        uint8_t hops = 0;
        if (!fleet::parseFleetCmd(content.c_str(), tag, hops, tgt, cmd, sizeof(cmd))) return;
        String targetId = tgt;
        if (targetId.equalsIgnoreCase("ALL")) targetId = "ALL";
        else if (targetId.equalsIgnoreCase(nodeId)) targetId = nodeId;
        else targetId.toUpperCase();
        const String command = meshExpandCommand(String(cmd));
        const bool mine = targetId == "ALL" || targetId == nodeId;
        const bool run = fleetCommandHeard(String(), targetId, command, tag, hops);
        if (!mine) return;
        if (!run) {
            Serial.printf("[FLEET] Already ran %s (%s), %s's copy skipped\n", command.c_str(), tag, sendingNode.c_str());
            return;
        }
        Serial.printf("[FLEET] Running %s (%s) relayed by %s\n", command.c_str(), tag, sendingNode.c_str());
        processCommand(command, targetId);
        return;
    }

    String payload = content;

    if (payload.startsWith("@")) {
      int spaceIndex = payload.indexOf(' ');
      if (spaceIndex > 0) {
          String targetId = payload.substring(1, spaceIndex);
          if (targetId.equalsIgnoreCase("ALL")) targetId = "ALL";
          else if (targetId.equalsIgnoreCase(nodeId)) targetId = nodeId;
          else if (!fromRadio) return;
          else targetId.toUpperCase();
          String command = meshExpandCommand(payload.substring(spaceIndex + 1));
          if (fromRadio) {
              const bool mine = targetId == "ALL" || targetId == nodeId;
              const String origin = meshIsNodeIdToken(sendingNode) ? sendingNode : String();
              const bool run = fleetCommandHeard(origin, targetId, command, nullptr, 0);
              if (!mine) return;
              if (!run) {
                  Serial.printf("[FLEET] Already ran %s from %s, repeat skipped\n", command.c_str(), sendingNode.c_str());
                  return;
              }
          }
          processCommand(command, targetId);
        }
    }
}

static uint8_t s_usbEarly[64];
static size_t s_usbEarlyLen = 0;
static size_t s_usbEarlyPos = 0;

void usbRecoverRx() {
    usb_serial_jtag_ll_disable_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT);
    if (!Serial.available()) s_usbEarlyLen = usb_serial_jtag_ll_read_rxfifo(s_usbEarly, sizeof(s_usbEarly));
    usb_serial_jtag_ll_ena_intr_mask(USB_SERIAL_JTAG_INTR_SERIAL_OUT_RECV_PKT);
}

void processUSBToMesh() {
    static String usbBuffer = "";

    for (;;) {
        const bool early = s_usbEarlyPos < s_usbEarlyLen;
        if (!early && !Serial.available()) break;
        char c = early ? (char)s_usbEarly[s_usbEarlyPos++] : (char)Serial.read();
        // A MeshCore app frame (0x3C) at line start: pass USB through to the radio
        if (c == 0x3C && usbBuffer.length() == 0 && g_meshcoreTransport) {
            if (early) {
                meshcoreBridge(s_usbEarly + s_usbEarlyPos - 1, s_usbEarlyLen - s_usbEarlyPos + 1);
                s_usbEarlyPos = s_usbEarlyLen;
            } else {
                const uint8_t first = 0x3C;
                meshcoreBridge(&first, 1);
            }
            Serial.println("[MC] Radio bridge closed");
            continue;
        }
#if defined(AH_USB_ECHO) && (AH_USB_ECHO)
        Serial.write(c);
#endif
        // Only process printable ASCII characters and line endings for mesh
        if ((c >= 32 && c <= 126) || c == '\n' || c == '\r') {
            if (c == '\n' || c == '\r') {
                usbBuffer.trim();
                if (usbBuffer.startsWith("SETTIME:")) {
                    time_t epoch = usbBuffer.substring(8).toInt();
                    if (epoch > 1609459200 && setRTCTimeFromEpoch(epoch)) {
                        Serial.println("OK: RTC set");
                    }
                } else if (usbBuffer == "FLEET") {
                    Serial.println(meshFleetJson());
                } else if (usbBuffer == "FLEET_CMDS") {
                    Serial.println(fleetCmdsJson());
                } else if (usbBuffer == "FLEET_DEVICES") {
                    fleetDevForEach([](const char *l, void *) { Serial.println(l); }, nullptr);
                    Serial.println("FLEET_DEVICES:END");
                } else if (usbBuffer.startsWith("FLEET_SEND:") || usbBuffer.startsWith("FLEET_SEND ")) {
                    String p = usbBuffer.substring(11);
                    p.trim();
                    int sp = p.indexOf(' ');
                    String msg = "Usage: FLEET_SEND <node> <command>";
                    int code = !meshEnabled ? 409 : sp > 0 ? fleetSend(p.substring(0, sp), p.substring(sp + 1), msg) : 400;
                    if (code == 409) msg = "Mesh disabled";
                    Serial.printf("FLEET_SEND:%d %s\n", code, msg.c_str());
                } else if (usbBuffer == "MESHCORE_ON" || usbBuffer == "MESHCORE_OFF") {
                    const bool on = usbBuffer == "MESHCORE_ON";
                    meshcoreSetTransport(on);
                    Serial.printf("MESHCORE_ACK:%s\n", on ? "ON" : "OFF");
                } else if (usbBuffer.length() > 0 && usbBuffer.length() <= MAX_MESH_SIZE) {
                    if (!usbBuffer.startsWith("[")) Serial.printf("[USB CMD] %s\n", meshRedactSecrets(usbBuffer).c_str());
                    processMeshMessage(usbBuffer.c_str(), false);
                } else if (usbBuffer.length() > 0) {
                    Serial.println("[MESH] Ignoring invalid message length");
                }
                usbBuffer = "";
            } else {
                usbBuffer += c;
            }
        } else {
            // ecchooooo
        }
        
        // Prevent buffer overflow at mesh limit
        if (usbBuffer.length() > MAX_MESH_SIZE) {
            Serial.println("[MESH] at 200 chars, clearing");
            usbBuffer = "";
        }
    }
}

bool sendMeshNotification(const Hit &hit) {
    if (triangulationActive) return false;
    if (!meshEnabled) return false;

    // Convert MAC to uint64_t for map lookup
    uint64_t macKey = 0;
    for (int i = 0; i < 6; i++) {
        macKey = (macKey << 8) | hit.mac[i];
    }

    unsigned long now = millis();
    bool shouldSend = false;

    // Check if we've seen this MAC before
    auto it = meshTargetStates.find(macKey);
    if (it == meshTargetStates.end()) {
        // New target - always send
        shouldSend = true;
    } else {
        const MeshTargetState &state = it->second;

        // Check if enough time has passed for this specific target
        if (now - state.lastSent < PER_TARGET_MIN_INTERVAL) {
            // Not enough time - check if there's a significant change
            int rssiDelta = abs(hit.rssi - state.lastRssi);

            if (rssiDelta >= RSSI_CHANGE_THRESHOLD) {
                shouldSend = true;  // Significant RSSI change
            } else if (gpsValid && state.hadGPS) {
                float latDelta = abs(gpsLat - state.lastLat);
                float lonDelta = abs(gpsLon - state.lastLon);
                if (latDelta >= GPS_CHANGE_THRESHOLD || lonDelta >= GPS_CHANGE_THRESHOLD) {
                    shouldSend = true;  // Significant GPS movement
                }
            } else if (gpsValid && !state.hadGPS) {
                shouldSend = true;  // GPS just became available
            }
        } else {
            // Enough time has passed - send update
            shouldSend = true;
        }
    }

    if (!shouldSend) {
        return false;
    }

    // Respect global mesh send rate limit
    if (now - lastMeshSend < meshSendInterval) {
        return false;
    }
    lastMeshSend = now;

    // Update the state for this MAC
    MeshTargetState newState;
    newState.lastSent = now;
    newState.lastRssi = hit.rssi;
    newState.lastLat = gpsValid ? gpsLat : 0.0;
    newState.lastLon = gpsValid ? gpsLon : 0.0;
    newState.hadGPS = gpsValid;
    if (meshTargetStates.size() >= 1000 && meshTargetStates.find(macKey) == meshTargetStates.end()) {
        for (auto sit = meshTargetStates.begin(); sit != meshTargetStates.end(); ) {
            if (now - sit->second.lastSent > (PER_TARGET_MIN_INTERVAL * 10)) sit = meshTargetStates.erase(sit);
            else ++sit;
        }
    }
    meshTargetStates[macKey] = newState;

    // Build and send the message
    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
             hit.mac[0], hit.mac[1], hit.mac[2], hit.mac[3], hit.mac[4], hit.mac[5]);

    String cleanName = "";
    if (strlen(hit.name) > 0 && strcmp(hit.name, "WiFi") != 0) {
        for (size_t i = 0; i < strlen(hit.name) && i < 32; i++) {
            char c = hit.name[i];
            if (c >= 32 && c <= 126) {
                cleanName += c;
            }
        }
    }

    char mesh_msg[MAX_MESH_SIZE];
    memset(mesh_msg, 0, sizeof(mesh_msg));

    String baseMsg = String(nodeId) + ": Target: " + String(mac_str) +
                     " RSSI:" + String(hit.rssi) +
                     " Type:" + (hit.isBLE ? "BLE" : "WiFi");

    if (cleanName.length() > 0) {
        baseMsg += " Name:" + cleanName;
    }

    if (gpsValid) {
        baseMsg += " GPS=" + String(gpsLat, 6) + "," + String(gpsLon, 6);
    }

    if (const char *v = lookupOuiVendor(hit.mac)) {
        String vs;
        for (const char *p = v; *p && *p != ' ' && *p != '(' && *p != ',' && vs.length() < 16; ++p) vs += *p;
        if (vs.length()) baseMsg += " V=" + vs;
    }

    if (hit.isBLE && hit.cls[0] && baseMsg.length() + 3 + strlen(hit.cls) < sizeof(mesh_msg)) {
        baseMsg += " C=" + String(hit.cls);
    }

    int msg_len = snprintf(mesh_msg, sizeof(mesh_msg), "%s", baseMsg.c_str());

    if (msg_len > 0 && msg_len <= (int)sizeof(mesh_msg) - 1) {
        Serial.printf("[MESH] %s\n", mesh_msg);
        meshEnqueuePrio(String(mesh_msg), PRIO_EVENT);
        return true;
    }
    return false;
}