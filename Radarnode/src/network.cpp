#include "network.h"
#include "hardware.h"
#include "radar.h"
#include "scanner.h"
#include <ArduinoJson.h>
#include <AsyncJson.h>
#include <deque>

// ── Mesh serial ───────────────────────────────────────────────────────────────
HardwareSerial    MeshSerial(0);   // UART0 — USB CDC handles console on both platforms
AsyncWebServer    server(80);
AsyncWebSocket    logWs("/log");
SemaphoreHandle_t serial1Mutex = nullptr;
static std::deque<String> logBuffer;  // replay buffer for late-joining log WS clients

// ── Web UI ─────────────────────────────────────────────────────────────────────
static const char RADAR_UI_HTML[] PROGMEM = R"=====(
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>RadarNode</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#000;color:#00cc00;font-family:monospace;display:flex;flex-direction:column;height:100vh;overflow:hidden}
header{display:flex;align-items:center;gap:12px;padding:6px 12px;border-bottom:1px solid #0a3a0a;font-size:12px}
header h1{font-size:14px;color:#00ff00}
.led{width:12px;height:12px;border-radius:50%;background:#1a1a1a;transition:background 0.2s;flex-shrink:0}
.led.on{background:#ff3c00;box-shadow:0 0 8px #ff3c00}
main{flex:1;display:flex;overflow:hidden}
#scope-wrap{flex:1;display:flex;align-items:center;justify-content:center;padding:8px}
canvas{max-width:100%;max-height:100%}
#scan-panel{width:360px;border-left:1px solid #0a3a0a;padding:8px;overflow-y:auto;
            transform:translateY(100%);transition:transform 0.3s ease-out;background:#000800}
#scan-panel.visible{transform:none}
#scan-panel h2{font-size:11px;color:#0a8a0a;margin-bottom:6px;letter-spacing:2px}
#candidates{list-style:none}
#candidates li{display:flex;gap:5px;align-items:center;padding:3px 2px;border-bottom:1px solid #0a2a0a;font-size:10px}
.sc{width:34px;text-align:right;font-weight:bold}
.sc.hi{color:#ff3c00}.sc.md{color:#ffaa00}.sc.lo{color:#00cc00}
.ty{width:28px;color:#0a8a0a}
.mc{flex:1;color:#00aa00;font-size:9px}
.nm{flex:1;color:#00cc00;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rs{width:44px;text-align:right;color:#006600;font-size:9px}
footer{display:flex;gap:16px;padding:4px 12px;border-top:1px solid #0a3a0a;font-size:11px;background:#000500}
footer span{color:#0a8a0a}
footer b{color:#00ff00}
#cfg{position:fixed;top:0;right:0;width:300px;height:100%;background:#000d00;
     border-left:1px solid #0a3a0a;padding:16px;display:none;overflow-y:auto;z-index:10}
#cfg.open{display:block}
label{display:block;margin:8px 0 2px;font-size:10px;color:#0a8a0a}
input[type=number]{width:100%;background:#001200;border:1px solid #0a3a0a;
  color:#00ff00;padding:3px 6px;font-family:monospace;font-size:11px}
button{background:#001200;border:1px solid #0a6a0a;color:#00cc00;
  padding:4px 10px;cursor:pointer;font-family:monospace;font-size:10px}
button:hover{background:#002200}
pre{font-size:9px;color:#006600;margin-top:8px;white-space:pre-wrap}
</style>
</head>
<body>
<header>
  <h1>RADARNODE</h1>
  <div class="led" id="led"></div>
  <span id="state-badge" style="font-size:10px;padding:2px 6px;background:#1a3a1a">IDLE</span>
  <span id="node-id" style="color:#006600;font-size:10px"></span>
  <span style="flex:1"></span>
  <button onclick="document.getElementById('cfg').classList.toggle('open')">CFG</button>
</header>
<main>
  <div id="scope-wrap"><canvas id="scope" width="580" height="580"></canvas></div>
  <div id="scan-panel">
    <h2>SCAN RESULTS</h2>
    <ul id="candidates"></ul>
  </div>
</main>
<footer>
  <span>DIST <b id="sd">--</b></span>
  <span>SPD <b id="sv">--</b></span>
  <span>ANG <b id="sa">--</b></span>
  <span>DIR <b id="sdir">--</b></span>
  <span>SNR <b id="ssnr">--</b></span>
</footer>
<div id="cfg">
  <h2 style="margin-bottom:10px">RADAR CONFIG</h2>
  <label>Max Distance (m)<input type="number" id="c-md" min="1" max="100" value="80"></label>
  <label>Direction (0=away 1=towards 2=both)<input type="number" id="c-dir" min="0" max="2" value="2"></label>
  <label>Min Speed (km/h)<input type="number" id="c-ms" min="0" max="250" value="5"></label>
  <label>Delay Time<input type="number" id="c-dl" min="0" max="255" value="1"></label>
  <label>Trigger Count<input type="number" id="c-tr" min="1" max="10" value="1"></label>
  <label>SNR Level (0=high 8=low)<input type="number" id="c-snr" min="0" max="8" value="4"></label>
  <label>Alarm Distance (m)<input type="number" id="c-ad" min="1" max="100" value="50"></label>
  <label>Alarm Speed (m/s)<input type="number" id="c-as" min="0" max="80" step="0.1" value="5"></label>
  <button onclick="saveConfig()" style="margin-top:10px;width:100%">SAVE</button>
  <button onclick="loadStats()" style="margin-top:4px;width:100%">STATS</button>
  <pre id="stats-out"></pre>
  <hr style="border-color:#0a3a0a;margin:12px 0">
  <h2 style="margin-bottom:8px">NETWORK</h2>
  <label>AP SSID<input type="text" id="c-ssid" style="width:100%;background:#001200;border:1px solid #0a3a0a;color:#00ff00;padding:3px 6px;font-family:monospace;font-size:11px"></label>
  <label>AP Password<input type="password" id="c-pass" style="width:100%;background:#001200;border:1px solid #0a3a0a;color:#00ff00;padding:3px 6px;font-family:monospace;font-size:11px"></label>
  <button onclick="saveNet()" style="margin-top:6px;width:100%">SAVE NETWORK</button>
</div>
<script>
fetch('/api/radar/config').then(r=>r.json()).then(d=>{
  document.getElementById('c-md').value=d.maxDist;
  document.getElementById('c-dir').value=d.dir;
  document.getElementById('c-ms').value=d.minSpd;
  document.getElementById('c-dl').value=d.delay;
  document.getElementById('c-tr').value=d.trigger;
  document.getElementById('c-snr').value=d.snr;
  document.getElementById('c-ad').value=d.alarmDist;
  document.getElementById('c-as').value=d.alarmSpd;
}).catch(function(){});

fetch('/api/info').then(r=>r.json()).then(d=>{
  document.getElementById('node-id').textContent=d.node||'';
}).catch(function(){});

function saveConfig(){
  fetch('/api/radar/config',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      maxDist:+document.getElementById('c-md').value,
      dir:+document.getElementById('c-dir').value,
      minSpd:+document.getElementById('c-ms').value,
      delay:+document.getElementById('c-dl').value,
      trigger:+document.getElementById('c-tr').value,
      snr:+document.getElementById('c-snr').value,
      alarmDist:+document.getElementById('c-ad').value,
      alarmSpd:+document.getElementById('c-as').value
    })}).then(r=>r.json()).then(d=>{if(d.ok)alert('Saved');});
}

function loadStats(){
  fetch('/api/radar/stats').then(r=>r.json()).then(d=>{
    document.getElementById('stats-out').textContent=JSON.stringify(d,null,2);});
}

function saveNet(){
  fetch('/api/config',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({
      ssid:document.getElementById('c-ssid').value,
      pass:document.getElementById('c-pass').value
    })}).then(r=>r.json()).then(d=>{if(d.ok)alert('Saved — reboot to apply');});
}

const cvs=document.getElementById('scope');
const ctx=cvs.getContext('2d');
let blips=[],radarState='idle',sweep=-Math.PI/2,lastT=0;
const DECAY=3000,RPM=4;

const WS_R=new WebSocket('ws://'+location.host+'/ws');
const WS_S=new WebSocket('ws://'+location.host+'/scanws');

WS_R.onmessage=function(e){
  const d=JSON.parse(e.data);
  radarState=d.state||'idle';
  const W=cvs.width,H=cvs.height,cx=W/2,cy=H/2,r=Math.min(W,H)/2-16;
  const rn=Math.min(d.d/100,1),rad=(d.a-90)*Math.PI/180;
  blips.push({x:cx+rn*r*Math.cos(rad),y:cy+rn*r*Math.sin(rad),t:performance.now(),alarm:d.alarm});
  document.getElementById('sd').textContent=(+d.d).toFixed(0)+'m';
  document.getElementById('sv').textContent=(+d.v).toFixed(1)+'m/s';
  document.getElementById('sa').textContent=(+d.a).toFixed(0)+'deg';
  document.getElementById('sdir').textContent=d.dir>0?'TOWARDS':'AWAY';
  document.getElementById('ssnr').textContent=(+d.snr).toFixed(0);
  document.getElementById('led').classList.toggle('on',d.alarm);
  const badges={idle:'#1a3a1a',triggered:'#3a2a00',linger:'#1a1a3a'};
  const sb=document.getElementById('state-badge');
  sb.style.background=badges[radarState]||'#1a3a1a';
  sb.textContent=radarState.toUpperCase();
  document.getElementById('scan-panel').classList.toggle('visible',
    d.state==='triggered'||d.state==='linger');
};

WS_S.onmessage=function(e){
  const ev=JSON.parse(e.data);
  const ul=document.getElementById('candidates');
  ul.innerHTML='';
  (ev.candidates||[]).forEach(c=>{
    const li=document.createElement('li');
    const pct=Math.round(c.score*100);
    const cls=pct>70?'hi':pct>40?'md':'lo';
    li.innerHTML='<span class="sc '+cls+'">'+pct+'%</span>'+
      '<span class="ty">'+(c.wifi?'WiFi':'BLE')+'</span>'+
      '<span class="mc">'+c.mac+'</span>'+
      '<span class="nm">'+(c.name||'')+'</span>'+
      '<span class="rs">'+c.rssi+'dBm</span>';
    ul.appendChild(li);
  });
};

function frame(ts){
  requestAnimationFrame(frame);
  const dt=(ts-lastT)/1000; lastT=ts;
  const W=cvs.width,H=cvs.height,cx=W/2,cy=H/2,r=Math.min(W,H)/2-16;
  ctx.fillStyle='rgba(0,0,0,0.04)'; ctx.fillRect(0,0,W,H);
  ctx.strokeStyle='#0a2a0a'; ctx.lineWidth=1;
  for(let i=1;i<=4;i++){ctx.beginPath();ctx.arc(cx,cy,r*i/4,0,2*Math.PI);ctx.stroke();}
  ctx.fillStyle='#1a6a1a'; ctx.font='9px monospace';
  ['25m','50m','75m','100m'].forEach((l,i)=>ctx.fillText(l,cx+r*(i+1)/4+2,cy+10));
  ctx.strokeStyle='#0f4f0f'; ctx.setLineDash([4,4]);
  [10,-10].forEach(deg=>{const a=(deg-90)*Math.PI/180;
    ctx.beginPath();ctx.moveTo(cx,cy);ctx.lineTo(cx+r*Math.cos(a),cy+r*Math.sin(a));ctx.stroke();});
  ctx.setLineDash([]);
  sweep+=dt*RPM*2*Math.PI/60;
  ctx.strokeStyle='rgba(0,255,0,0.85)'; ctx.lineWidth=2;
  ctx.beginPath();ctx.moveTo(cx,cy);ctx.lineTo(cx+r*Math.cos(sweep),cy+r*Math.sin(sweep));ctx.stroke();
  const now=ts;
  blips=blips.filter(b=>now-b.t<DECAY);
  blips.forEach(b=>{
    const age=(now-b.t)/DECAY;
    ctx.fillStyle=b.alarm?'rgba(255,60,0,'+(1-age)+')':'rgba(0,255,0,'+(1-age)+')';
    ctx.beginPath();ctx.arc(b.x,b.y,4,0,2*Math.PI);ctx.fill();});
}
requestAnimationFrame(frame);
</script>
</body>
</html>
)=====";

// ── WebSocket event handlers ───────────────────────────────────────────────────
static void onRadarWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
                            AwsEventType type, void *arg, uint8_t *data, size_t len) {
    if (type == WS_EVT_CONNECT) {
        RadarSample s;
        if (xSemaphoreTake(latestSampleMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            s = latestSample;
            xSemaphoreGive(latestSampleMutex);
        }
        broadcastRadarSample(s);
    }
    if (type == WS_EVT_DISCONNECT) srv->cleanupClients();
}

static void onLogWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
                          AwsEventType type, void *arg, uint8_t *data, size_t len) {
    if (type == WS_EVT_CONNECT) {
        for (auto &l : logBuffer) client->text(l);
    }
    if (type == WS_EVT_DISCONNECT) srv->cleanupClients();
}

static void onGenericWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
                              AwsEventType type, void *arg, uint8_t *data, size_t len) {
    if (type == WS_EVT_DISCONNECT) srv->cleanupClients();
}

// ── Mesh serial ────────────────────────────────────────────────────────────────
void initializeMesh() {
    MESH_SERIAL.end();
    delay(100);
    MESH_SERIAL.setRxBufferSize(2048);
    MESH_SERIAL.setTxBufferSize(4096);
    MESH_SERIAL.begin(115200, SERIAL_8N1, MESH_RX_PIN, MESH_TX_PIN);
    MESH_SERIAL.setTimeout(100);
    delay(100);
    while (MESH_SERIAL.available()) MESH_SERIAL.read();
    delay(300);
    serial1Mutex = xSemaphoreCreateMutex();
    Serial.printf("[MESH] UART0 on RX:%d TX:%d\n", MESH_RX_PIN, MESH_TX_PIN);
}

void sendToMeshSerial(const String &msg, bool canDelay) {
    if (serial1Mutex == nullptr) return;
    size_t msgLen = msg.length() + 2;
    if (xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    if (MESH_SERIAL.availableForWrite() < (int)msgLen) {
        xSemaphoreGive(serial1Mutex);
        return;
    }
    MESH_SERIAL.println(msg);
    Serial.printf("[MESH TX] %s\n", msg.c_str());
    MESH_SERIAL.flush();
    delay(50);
    xSemaphoreGive(serial1Mutex);
}

void broadcastToLog(const String &msg) {
    String ts   = getFormattedTimestamp();
    String line = "[" + ts + "] " + msg;
    if (logBuffer.size() >= 200) logBuffer.pop_front();
    logBuffer.push_back(line);
    if (logWs.count() > 0) logWs.textAll(line);
}

void broadcastToTerminal(const String &msg) {
    broadcastToLog(msg);
}

// ── Mesh message processor ────────────────────────────────────────────────────
void processMeshMessage(const String &msg) {
    int colonIdx = msg.indexOf(": ");
    if (colonIdx < 0) return;
    String senderId = msg.substring(0, colonIdx);
    String cmd      = msg.substring(colonIdx + 2);

    if (cmd.startsWith("TIME_SYNC_REQ:")) {
        time_t myTime = getClockEpoch();
        String resp = getNodeId() + ": TIME_SYNC_RESP:"
                    + String((unsigned long)myTime) + ":0:"
                    + String(micros()) + ":0";
        sendToMeshSerial(resp, false);
    } else if (cmd.startsWith("TIME_SYNC_RESP:")) {
        String payload = cmd.substring(15);
        int c1 = payload.indexOf(':');
        if (c1 >= 0 && getClockEpoch() == 0) {
            time_t remoteTime = (time_t)strtoul(payload.substring(0, c1).c_str(), nullptr, 10);
            if (remoteTime > 1000000000L) {
                setClockFromEpoch(remoteTime);
                Serial.printf("[SYNC] Clock set from %s: %lu\n", senderId.c_str(), (unsigned long)remoteTime);
            }
        }
    } else {
        Serial.printf("[MESH RX] %s: %s\n", senderId.c_str(), cmd.c_str());
        broadcastToLog("[MESH RX] " + senderId + ": " + cmd);
    }
}

// ── uartForwardTask ────────────────────────────────────────────────────────────
void uartForwardTask(void *param) {
    static String meshBuf = "";
    meshBuf.reserve(256);
    while (true) {
        while (MESH_SERIAL.available()) {
            char c = MESH_SERIAL.read();
            if (c == '\n' || c == '\r') {
                meshBuf.trim();
                if (meshBuf.length() > 5 && meshBuf.length() < 512)
                    processMeshMessage(meshBuf);
                meshBuf = "";
            } else {
                meshBuf += c;
                if (meshBuf.length() > 512) meshBuf = "";
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────
static void handleRoot(AsyncWebServerRequest *req) {
    req->send(200, "text/html", RADAR_UI_HTML);
}

static void handleInfo(AsyncWebServerRequest *req) {
    DynamicJsonDocument doc(512);
    doc["ip"]        = WiFi.softAPIP().toString();
    doc["node"]      = getNodeId();
    doc["timestamp"] = getFormattedTimestamp();
    JsonObject gpsObj = doc.createNestedObject("gps");
    gpsObj["valid"] = gpsValid;
    gpsObj["sats"]  = gps.satellites.isValid() ? (int)gps.satellites.value() : -1;
    if (gpsValid) { gpsObj["lat"] = gpsLat; gpsObj["lon"] = gpsLon; }
    String s; serializeJson(doc, s);
    req->send(200, "application/json", s);
}

static void handleDiag(AsyncWebServerRequest *req) {
    req->send(200, "text/plain", getDiagnostics());
}

static void handleLogCsv(AsyncWebServerRequest *req) {
    static const size_t LOG_CAP = 512;  // matches RADAR_LOG_SIZE in radar.cpp
    String csv = "t_ms,distance_m,speed_mps,angle_deg,direction,alarm\n";
    size_t count = radarLogWrapped ? LOG_CAP : radarLogHead;
    size_t start = radarLogWrapped ? radarLogHead : 0;
    for (size_t i = 0; i < count; i++) {
        size_t idx = (start + i) % LOG_CAP;
        const RadarLogRow &r = radarLog[idx];
        csv += String(r.t_ms) + ","
             + String(isnan(r.d) ? 0.0f : r.d, 3) + ","
             + String(isnan(r.v) ? 0.0f : r.v, 3) + ","
             + String(isnan(r.a) ? 0.0f : r.a, 3) + ","
             + String(r.dir) + ","
             + (r.alarm ? "1" : "0") + "\n";
    }
    AsyncWebServerResponse *resp = req->beginResponse(200, "text/csv", csv);
    resp->addHeader("Content-Disposition", "attachment; filename=radarnode_log.csv");
    req->send(resp);
}

static void handleConfig(AsyncWebServerRequest *req, uint8_t *data, size_t len, size_t, size_t) {
    DynamicJsonDocument doc(256);
    if (deserializeJson(doc, data, len)) {
        req->send(400, "application/json", "{\"error\":\"bad json\"}");
        return;
    }
    if (doc["ssid"].is<const char*>()) prefs.putString("apSsid", (const char*)doc["ssid"]);
    if (doc["pass"].is<const char*>()) prefs.putString("apPass", (const char*)doc["pass"]);
    req->send(200, "application/json", "{\"ok\":true}");
}

// ── Radar config REST ─────────────────────────────────────────────────────────
static void handleRadarConfigGet(AsyncWebServerRequest *req) {
    StaticJsonDocument<256> doc;
    doc["maxDist"]   = prefs.getUChar("rMaxDist",  80);
    doc["dir"]       = prefs.getUChar("rDir",       2);
    doc["minSpd"]    = prefs.getUChar("rMinSpd",    5);
    doc["delay"]     = prefs.getUChar("rDelay",     1);
    doc["trigger"]   = prefs.getUChar("rTrigger",   1);
    doc["snr"]       = prefs.getUChar("rSnr",       4);
    doc["alarmDist"] = prefs.getFloat("rAlarmDist", 50.0f);
    doc["alarmSpd"]  = prefs.getFloat("rAlarmSpd",   5.0f);
    String out; serializeJson(doc, out);
    req->send(200, "application/json", out);
}

static void handleRadarConfigPost(AsyncWebServerRequest *req, JsonVariant &json) {
    uint8_t maxDist   = json["maxDist"]   | 80;
    uint8_t dir       = json["dir"]       | 2;
    uint8_t minSpd    = json["minSpd"]    | 5;
    uint8_t delay     = json["delay"]     | 1;
    uint8_t trigger   = json["trigger"]   | 1;
    uint8_t snr       = json["snr"]       | 4;
    float   alarmDist = json["alarmDist"] | 50.0f;
    float   alarmSpd  = json["alarmSpd"]  | 5.0f;

    sensor.enableConfiguration();
    sensor.setDetectionParameters(maxDist, dir, minSpd, delay);
    sensor.setSensitivityParameters(trigger, snr);
    sensor.endConfiguration();

    alarmDistM    = alarmDist;
    alarmSpeedMps = alarmSpd;

    saveRadarPrefs(maxDist, dir, minSpd, delay, trigger, snr, alarmDist, alarmSpd);
    req->send(200, "application/json", "{\"ok\":true}");
}

static void handleRadarStats(AsyncWebServerRequest *req) {
    StaticJsonDocument<256> doc;
    if (xSemaphoreTake(radarStatsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        doc["total"]     = radarStats.totalDetections;
        doc["alarms"]    = radarStats.alarmCount;
        doc["lastAlarm"] = radarStats.lastAlarmMs;
        doc["maxSpd"]    = radarStats.maxSpeedMps;
        doc["minDist"]   = radarStats.minDistM;
        xSemaphoreGive(radarStatsMutex);
    }
    String out; serializeJson(doc, out);
    req->send(200, "application/json", out);
}

static void handleEvents(AsyncWebServerRequest *req) {
    DynamicJsonDocument doc(8192);
    JsonArray arr = doc.to<JsonArray>();
    if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        for (auto &ev : detectionEvents) {
            JsonObject o = arr.createNestedObject();
            o["t"]    = ev.t_ms;
            o["dist"] = ev.radarDistM;
            o["spd"]  = ev.radarSpeedMps;
            o["ang"]  = ev.radarAngleDeg;
            o["dir"]  = ev.radarDirection;
            JsonArray ca = o.createNestedArray("c");
            for (auto &c : ev.candidates) {
                JsonObject co = ca.createNestedObject();
                co["mac"]   = c.mac;
                co["name"]  = c.name;
                co["score"] = c.score;
                co["rssi"]  = c.rssi;
                co["wifi"]  = c.isWifi;
            }
        }
        xSemaphoreGive(detectionEventsMutex);
    }
    String out; serializeJson(doc, out);
    req->send(200, "application/json", out);
}

// ── initializeNetwork ──────────────────────────────────────────────────────────
void initializeNetwork() {
    Serial.println("[NET] Initializing mesh UART...");
    initializeMesh();

    Serial.println("[NET] Starting AP...");
    WiFi.mode(WIFI_AP);
    WiFi.softAPConfig(IPAddress(192,168,4,1), IPAddress(192,168,4,1), IPAddress(255,255,255,0));

    String ssid = prefs.getString("apSsid", "");
    String pass = prefs.getString("apPass", AP_PASS);
    if (ssid.length() == 0) {
        char buf[32];
        snprintf(buf, sizeof(buf), "%s-%06X", AP_SSID_PREFIX,
                 (unsigned int)(ESP.getEfuseMac() & 0xFFFFFF));
        ssid = String(buf);
    }
    if (pass.length() < 8) pass = AP_PASS;

    WiFi.softAP(ssid.c_str(), pass.c_str(), 6, 0, 4);
    delay(500);
    WiFi.setHostname("radarnode");
    if (MDNS.begin("radarnode")) MDNS.addService("http", "tcp", 80);
    Serial.printf("[NET] AP: %s  IP: %s  pass: %s\n",
                  ssid.c_str(), WiFi.softAPIP().toString().c_str(), pass.c_str());

    startWebServer();
}

// ── startWebServer ─────────────────────────────────────────────────────────────
void startWebServer() {
    radarWs.onEvent(onRadarWsEvent);
    server.addHandler(&radarWs);

    scanWs.onEvent(onGenericWsEvent);
    server.addHandler(&scanWs);

    logWs.onEvent(onLogWsEvent);
    server.addHandler(&logWs);

    server.on("/",             HTTP_GET, handleRoot);
    server.on("/api/info",     HTTP_GET, handleInfo);
    server.on("/api/diag",     HTTP_GET, handleDiag);
    server.on("/api/log.csv",  HTTP_GET, handleLogCsv);
    server.on("/api/radar/stats",  HTTP_GET, handleRadarStats);
    server.on("/api/radar/config", HTTP_GET, handleRadarConfigGet);
    server.on("/api/events",   HTTP_GET, handleEvents);
    server.on("/api/config",   HTTP_POST,
        [](AsyncWebServerRequest *r){}, nullptr, handleConfig);

    server.addHandler(new AsyncCallbackJsonWebHandler("/api/radar/config",
        [](AsyncWebServerRequest *req, JsonVariant &json) {
            handleRadarConfigPost(req, json);
        }));

    DefaultHeaders::Instance().addHeader("Access-Control-Allow-Origin", "*");
    server.begin();
    Serial.println("[NET] HTTP server started — http://192.168.4.1/");
}
