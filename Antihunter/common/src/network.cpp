#include "ah_network.h"
#include "hardware.h"
#include "scanner.h"
#include "main.h"
#include "detect.h"
#include "triangulation.h"
#include <RTClib.h>
#include <esp_timer.h>
#include <mutex>

extern "C"
{
#include "esp_wifi.h"
#include "esp_coexist.h"
}

bool meshEnabled = true;
bool hbEnabled = false;
uint32_t hbInterval = 1800000;
bool vibrationEnabled = true;
unsigned long meshSendInterval = 3000;
std::atomic<bool> g_eraseWipeBusy{false};
bool triangulationOrchestratorAssigned = false;

extern Preferences prefs;
extern std::atomic<bool> scanning;
extern TaskHandle_t workerTaskHandle;
extern TaskHandle_t blueTeamTaskHandle;
void processCommand(const String &command, const String &targetId);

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

    Serial1.println(message);
    Serial.printf("[MESH TX] %s\n", message.c_str());

    Serial1.flush();
    s_radioLastTxMs = millis();
    s_radioBurstBytes += msgLen;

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

    return true;
}

void initializeNetwork()
{
  esp_coex_preference_set(AH_WEB_UI ? ESP_COEX_PREFER_WIFI : ESP_COEX_PREFER_BALANCE);
  Serial.println("Initializing mesh UART...");
  initializeMesh();
#if AH_WEB_UI
  memMark("mesh");
  startSoftApAndWeb();
#else
  delay(150);
  Serial.println("Headless mesh mode ready");
#endif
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
  if ((int)line.length() > MAX_MESH_SIZE) { msg = "Too long for one mesh message"; return 413; }
  if (!sendToSerial1(line, true)) { msg = "Mesh busy - retry"; return 503; }
  fleetNoteSent(node, cmd);
  msg = "Sent to " + node;
  return 200;
}

static std::mutex s_schedMutex;
static String s_sched;
static bool s_schedLoaded = false;

static void schedLoadLocked() {
  if (s_schedLoaded) return;
  s_sched = prefsGetString("sched", "");
  s_schedLoaded = true;
}

#if AH_WEB_UI
static int64_t s_schedClockOff = 0;

time_t schedNow() {
  time_t e = getRTCEpoch();
  if (e > 1609459200) return e;
  return s_schedClockOff ? (time_t)(s_schedClockOff + esp_timer_get_time() / 1000000) : 0;
}

void schedSetClock(int64_t epoch) {
  if (epoch > 1609459200) s_schedClockOff = epoch - esp_timer_get_time() / 1000000;
}
#else
time_t schedNow() {
  const time_t e = getRTCEpoch();
  return e >= 1609459200 ? e : 0;
}
#endif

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

#if !AH_WEB_UI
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
#endif

static bool schedScanBusy() {
  return scanBusy() || triangulationActive;
}

static int schedFire(const String &path, const String &body) {
#if AH_WEB_UI
  return schedPost(path, body);
#else
  String cmd = schedCommand(path, body);
  Serial.printf("[SCHED] Firing: %s\n", cmd.c_str());
  if (!cmd.length()) return 400;
  processCommand(cmd, "");
  return schedScanBusy() ? 200 : 500;
#endif
}

int schedAddBlock(const String &at, long period, const String &path, const String &body, String &msg) {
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
  bool bodyOk = schedPathOk(path) && body.indexOf('\n') < 0 && body.indexOf('|') < 0 && body.length() <= 1024;
#if !AH_WEB_UI
  bodyOk = bodyOk && schedCommand(path, body).length() > 0;
#endif
  if (!bodyOk) {
    msg = "Invalid scan request";
    return 400;
  }
  String ln = String((uint32_t)next) + "|" + String(period) + "|" + path + "|" + body + "\n";
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoadLocked();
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

#if AH_WEB_UI
bool schedDelLine(const String &del) {
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoadLocked();
  String out;
  bool found = false;
  int p = 0;
  while (p < (int)s_sched.length()) {
    int nl = s_sched.indexOf('\n', p);
    if (nl < 0) nl = s_sched.length();
    String ln = s_sched.substring(p, nl);
    p = nl + 1;
    if (!found && ln == del) { found = true; continue; }
    out += ln + "\n";
  }
  if (!found) return false;
  s_sched = out;
  prefs.putString("sched", s_sched);
  return true;
}
#endif

bool schedDelIndex(int want) {
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoadLocked();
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
  return ok;
}

String schedListText() {
  std::lock_guard<std::mutex> lk(s_schedMutex);
  schedLoadLocked();
  return s_sched;
}

static String s_runPath, s_runBody, s_resumePath, s_resumeBody;
static uint32_t s_runEndMs = 0;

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

void scheduleTick() {
  static uint32_t last = 0;
  if (millis() - last < 5000) return;
  last = millis();
  if (s_runEndMs && !schedScanBusy()) s_runEndMs = 0;
  if (schedScanBusy()) return;
  if (attack_responsePending() || vibAutoScanPending || vibAutoScanWaiting()) return;
  if (s_resumePath.length()) {
    int rc = schedFire(s_resumePath, s_resumeBody);
    if (rc == 0 || rc == 409) return;
    if (rc >= 200 && rc < 300) schedMarkRunning(s_resumePath, s_resumeBody);
    s_resumePath = "";
    s_resumeBody = "";
    return;
  }
  time_t now = schedNow();
  if (!now) return;
  String fireLine;
  {
    std::lock_guard<std::mutex> lk(s_schedMutex);
    schedLoadLocked();
    if (!s_sched.length()) return;
    String out;
    bool dropped = false;
    int p = 0;
    while (p < (int)s_sched.length()) {
      int nl = s_sched.indexOf('\n', p);
      if (nl < 0) nl = s_sched.length();
      String ln = s_sched.substring(p, nl);
      p = nl + 1;
      int a = ln.indexOf('|'), b = ln.indexOf('|', a + 1), c = ln.indexOf('|', b + 1);
      if (a < 0 || b < 0 || c < 0 || !schedPathOk(ln.substring(b + 1, c))) { dropped = true; continue; }
      if (!fireLine.length() && (time_t)ln.substring(0, a).toInt() <= now) fireLine = ln;
      out += ln + "\n";
    }
    if (dropped) {
      s_sched = out;
      prefs.putString("sched", s_sched);
    }
  }
  if (!fireLine.length()) return;
  int a = fireLine.indexOf('|'), b = fireLine.indexOf('|', a + 1), c = fireLine.indexOf('|', b + 1);
  int code = schedFire(fireLine.substring(b + 1, c), fireLine.substring(c + 1));
  if (code == 0 || code == 409) return;
  if (code >= 200 && code < 300) schedMarkRunning(fireLine.substring(b + 1, c), fireLine.substring(c + 1));
  std::lock_guard<std::mutex> lk(s_schedMutex);
  String out;
  bool done = false;
  int p = 0;
  while (p < (int)s_sched.length()) {
    int nl = s_sched.indexOf('\n', p);
    if (nl < 0) nl = s_sched.length();
    String ln = s_sched.substring(p, nl);
    p = nl + 1;
    if (!done && ln == fireLine) {
      done = true;
      time_t next = (time_t)ln.substring(0, a).toInt();
      uint32_t period = (uint32_t)ln.substring(a + 1, b).toInt();
      if (!period) continue;
      while (next <= now) next = (period % 86400 == 0) ? nodeLocalAddDays(next, period / 86400) : next + period;
      ln = String((uint32_t)next) + ln.substring(a);
    }
    out += ln + "\n";
  }
  if (done) {
    s_sched = out;
    prefs.putString("sched", s_sched);
  }
}

bool spawnSecureErase(const String &reason) {
    String* reasonPtr = new String(reason);
    if (xTaskCreate([](void* param) {
        String* rp = static_cast<String*>(param);
        delay(1000);
        bool success = executeSecureErase(*rp);
        Serial.println(success ? "Erase completed" : "Erase failed");
        if (*rp == "Force command") sendToSerial1(getNodeId() + (success ? ": ERASE_ACK:COMPLETE" : ": ERASE_ACK:FAILED"), true);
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
