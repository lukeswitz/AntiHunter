// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "ah_network.h"
#include "fleet_relay.h"
#include "fleet_devices.h"
#include "scanner.h"
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include "esp_heap_caps.h"
#if AH_SELFTEST
#include <HTTPClient.h>
#endif

extern std::atomic<uint32_t> meshTxDroppedFull;
extern std::map<String, MeshFleetEntry> meshFleet;
extern bool s_fleetRosterDirty;
extern SemaphoreHandle_t meshFleetMutex;
extern std::mutex s_fleetMtx;
extern fleetdev::Table s_fdev;
extern std::mutex s_fdevMtx;

uint32_t meshTxDroppedCount() {
    return meshTxDroppedFull.load();
}

#if AH_SELFTEST
extern void selftestReport(const char *name, bool pass, const String &detail);

static int selftestHttp(const char *method, const String &path, const String &body, String &resp) {
  HTTPClient http;
  http.setTimeout(4000);
  if (!http.begin("http://127.0.0.1" + path)) { resp = "begin failed"; return -1; }
  int code;
  if (String(method) == "POST") {
    http.addHeader("Content-Type", "application/x-www-form-urlencoded");
    code = http.POST(body);
  } else {
    code = http.GET();
  }
  resp = code > 0 ? http.getString() : http.errorToString(code);
  http.end();
  return code;
}

void selftestHttpCheck() {
  String r;
  int c = selftestHttp("POST", "/data-cfg", "campaign=st2", r);
  selftestReport("http_start", c == 200 && r.indexOf("\"campaign\":\"st2\"") >= 0, String(c) + " " + r);
  c = selftestHttp("GET", "/data-cfg", "", r);
  selftestReport("http_cfg_get", c == 200 && r.indexOf("\"campaign\":\"st2\"") >= 0, String(c) + " " + r);
  c = selftestHttp("POST", "/data-cfg", "campaign=%21%21%21", r);
  selftestReport("http_bad_name", c == 400, String(c) + " " + r);
  c = selftestHttp("GET", "/api/campaigns.csv", "", r);
  int s = r.lastIndexOf("START,st2,");
  selftestReport("http_csv", c == 200 && s >= 0, String(c) + " " + (s >= 0 ? r.substring(s, r.indexOf('\n', s)) : String("missing")));
  c = selftestHttp("POST", "/api/fleet/send", "node=ZZ9&cmd=CAMPAIGN_STATUS", r);
  selftestReport("http_fleet_allow", c == 200 || c == 503, String(c) + " " + r);
  c = selftestHttp("POST", "/api/fleet/send", "node=ZZ9&cmd=BLE_CLASSIFY%3A1", r);
  selftestReport("http_fleet_allow_cls", c == 200 || c == 503, String(c) + " " + r);
  c = selftestHttp("POST", "/api/fleet/send", "node=ZZ9&cmd=FACTORY_RESET%3AFULL%3Ax", r);
  selftestReport("http_fleet_deny", c == 400, String(c) + " " + r);
  c = selftestHttp("POST", "/data-cfg", "stop=1", r);
  selftestReport("http_stop", c == 200 && r.indexOf("\"campaign\":\"\"") >= 0, String(c) + " " + r);
}

void selftestHttpCommand(const String &command) {
      String p = command.substring(14);
      bool post = p.startsWith("POST ");
      String path = post ? p.substring(5) : p;
      String body;
      int sp = post ? path.indexOf(' ') : -1;
      if (sp > 0) { body = path.substring(sp + 1); path = path.substring(0, sp); }
      String r;
      int c = selftestHttp(post ? "POST" : "GET", path, body, r);
      Serial.printf("[SELFTEST] http %d %s\n", c, r.c_str());
      Serial.printf("[SELFTEST] http len=%u tail=%s\n", (unsigned)r.length(),
                    r.substring(r.length() > 80 ? r.length() - 80 : 0).c_str());
}

void selftestDevDbStream(const String &command) {
      const String want = command.length() > 21 ? command.substring(21) : String();
      auto st = std::make_unique<DeviceDBStream>();
      auto buf = std::make_unique<uint8_t[]>(1024);
      size_t total = 0, rows = 0, matched = 0, waits = 0;
      char first = 0, last = 0;
      String row;
      const uint32_t t0 = millis();
      uint32_t waitMs = 0;
      for (size_t n; (n = deviceDBStreamFill(*st, buf.get(), 1024)) > 0; ) {
          if (n == DB_STREAM_WAIT) {
              waits++;
              vTaskDelay(pdMS_TO_TICKS(50));
              waitMs = millis() - t0;
              continue;
          }
          if (!total) first = (char)buf[0];
          last = (char)buf[n - 1];
          for (size_t i = 0; i < n; i++) {
              if (buf[i] == '{') { rows++; row = ""; }
              if (want.length()) row += (char)buf[i];
              if (buf[i] == '}' && want.length() && row.indexOf(want) >= 0 && ++matched <= 3)
                  Serial.printf("[SELFTEST] devdb row %s\n", row.c_str());
          }
          total += n;
          vTaskDelay(1);
      }
      Serial.printf("[SELFTEST] devdb stream bytes=%u rows=%u matched=%u first=%c last=%c db=%u psram_free=%u waits=%u wait_ms=%u total_ms=%u\n",
                    (unsigned)total, (unsigned)rows, (unsigned)matched, first ? first : '-', last ? last : '-',
                    (unsigned)getDeviceDBSize(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                    (unsigned)waits, (unsigned)waitMs, (unsigned)(millis() - t0));
}

void selftestProbeDbStream(const String &command) {
      // Drains the /api/probedb stream in this task; the loopback HTTP client starves async_tcp on large bodies. Optional ":<MAC>" prints that row.
      const String want = command.length() > 23 ? command.substring(23) : String();
      auto st = std::make_unique<ProbeDBStream>();
      auto buf = std::make_unique<uint8_t[]>(1024);
      size_t total = 0, rows = 0, waits = 0, matched = 0;
      char first = 0, last = 0;
      String row;
      const uint32_t t0 = millis();
      uint32_t waitMs = 0;
      for (size_t n; (n = probeDBStreamFill(*st, buf.get(), 1024)) > 0; ) {
          if (n == DB_STREAM_WAIT) {
              waits++;
              vTaskDelay(pdMS_TO_TICKS(50));
              waitMs = millis() - t0;
              continue;
          }
          if (!total) first = (char)buf[0];
          last = (char)buf[n - 1];
          for (size_t i = 0; i < n; i++) {
              if (buf[i] == '{') { rows++; row = ""; }
              if (want.length()) row += (char)buf[i];
              if (buf[i] == '}' && want.length() && row.indexOf(want) >= 0 && ++matched <= 3)
                  Serial.printf("[SELFTEST] probedb row %s\n", row.c_str());
          }
          total += n;
          vTaskDelay(1);
      }
      Serial.printf("[SELFTEST] probedb stream bytes=%u rows=%u first=%c last=%c db=%u waits=%u wait_ms=%u total_ms=%u matched=%u\n",
                    (unsigned)total, (unsigned)rows, first, last, (unsigned)getProbeDBSize(),
                    (unsigned)waits, (unsigned)waitMs, (unsigned)(millis() - t0), (unsigned)matched);
}
#endif

void meshFleetClear() {
    if (!meshFleetMutex || xSemaphoreTake(meshFleetMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    meshFleet.clear();
    s_fleetRosterDirty = true;
    xSemaphoreGive(meshFleetMutex);
}

struct FleetReply {
    uint32_t ms;
    char node[fleet::kIdLen];
    char line[200];
};
static constexpr size_t kFleetReplies = 48;
static FleetReply *s_fleetReplies = nullptr;
static size_t s_fleetReplyNext = 0;

void fleetRepliesInit() {
    s_fleetReplies = static_cast<FleetReply *>(heap_caps_calloc(kFleetReplies, sizeof(FleetReply), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    Serial.printf("[FLEET] Command log ready (%u bytes PSRAM), reply log %s\n", (unsigned)sizeof(fleet::State),
                  s_fleetReplies ? "ready" : "off (no PSRAM)");
}

void fleetReplyRecord(const String &sender, const String &payload, uint32_t now) {
    const bool data = payload.startsWith("SCAN_DONE:") || (payload.startsWith("DV") && isdigit((unsigned char)payload[2]));
    if (s_fleetReplies && !data && (fleet::replyPrefixOf(payload.c_str()) || payload.startsWith("SCHED_ITEM:"))) {
        FleetReply &r = s_fleetReplies[s_fleetReplyNext];
        s_fleetReplyNext = (s_fleetReplyNext + 1) % kFleetReplies;
        r.ms = now | 1;
        snprintf(r.node, sizeof(r.node), "%s", sender.c_str());
        snprintf(r.line, sizeof(r.line), "%s", payload.c_str());
    }
}

String fleetRepliesJson() {
    String out = "[";
    std::lock_guard<std::mutex> lk(s_fleetMtx);
    if (!s_fleetReplies) return "[]";
    const uint32_t now = millis();
    bool first = true;
    for (size_t k = 0; k < kFleetReplies; ++k) {
        const FleetReply &r = s_fleetReplies[(s_fleetReplyNext + k) % kFleetReplies];
        if (!r.ms) continue;
        String line;
        for (const char *p = r.line; *p; ++p) {
            if (*p == '"' || *p == '\\') line += '\\';
            line += *p;
        }
        if (!first) out += ",";
        first = false;
        out += "{\"node\":\"" + String(r.node) + "\",\"age_ms\":" + String(now - r.ms) + ",\"line\":\"" + line + "\"}";
    }
    return out + "]";
}

void fleetDevClear() {
    std::lock_guard<std::mutex> lk(s_fdevMtx);
    fleetdev::clear(s_fdev);
}
