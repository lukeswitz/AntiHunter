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
<html lang="en">
<head>
<meta charset="utf-8">
<title>RadarNode</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{
  --bg:#0a0e14;--surf:rgba(26,31,46,0.75);--bord:rgba(74,144,226,0.18);
  --txt:#e8f0f7;--mute:#6b7a8d;--acc:#4a90e2;--accbg:rgba(74,144,226,0.1);
  --succ:#10b981;--warn:#f59e0b;--dang:#ef4444;
  --shad:0 8px 32px rgba(0,0,0,0.4);--glow:0 0 20px rgba(74,144,226,0.25);
  --blur:blur(16px) saturate(180%);
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--txt);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden;font-size:13px}
/* Header */
header{display:flex;align-items:center;gap:10px;padding:10px 20px;border-bottom:1px solid var(--bord);background:rgba(10,14,20,0.9);backdrop-filter:var(--blur);flex-shrink:0;z-index:50}
.logo{font-size:16px;font-weight:700;letter-spacing:-0.02em;background:linear-gradient(135deg,#4a90e2,#7eb3f0);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.node-tag{font-size:11px;color:var(--mute);font-family:monospace;padding:2px 8px;border:1px solid var(--bord);border-radius:4px}
.hspacer{flex:1}
.state-pill{padding:3px 10px;border-radius:12px;font-size:11px;font-weight:600;letter-spacing:0.04em;border:1px solid;transition:all 0.3s}
.s-idle{border-color:var(--bord);color:var(--mute)}
.s-triggered{border-color:var(--warn);color:var(--warn);background:rgba(245,158,11,0.1);box-shadow:0 0 12px rgba(245,158,11,0.2)}
.s-linger{border-color:var(--acc);color:var(--acc);background:var(--accbg);box-shadow:var(--glow)}
.alarm-dot{width:9px;height:9px;border-radius:50%;background:#1e2a3a;transition:all 0.2s;flex-shrink:0}
.alarm-dot.on{background:#ef4444;box-shadow:0 0 10px rgba(239,68,68,0.7)}
.hbtn{padding:5px 14px;border-radius:6px;border:1px solid var(--bord);background:transparent;color:var(--mute);cursor:pointer;font-size:11px;font-family:inherit;transition:0.2s}
.hbtn:hover{border-color:var(--acc);color:var(--acc)}
/* Main */
main{flex:1;display:flex;overflow:hidden;min-height:0}
/* Left: scope + stat bar */
#scope-col{display:flex;flex-direction:column;flex-shrink:0;border-right:1px solid var(--bord)}
#scope-wrap{flex:1;display:flex;align-items:center;justify-content:center;padding:20px;background:rgba(0,5,15,0.6)}
canvas{display:block}
#stat-bar{display:grid;grid-template-columns:repeat(5,1fr);border-top:1px solid var(--bord);flex-shrink:0}
.stat-cell{padding:10px 8px;text-align:center;border-right:1px solid var(--bord)}
.stat-cell:last-child{border-right:none}
.slabel{font-size:9px;text-transform:uppercase;letter-spacing:0.08em;color:var(--mute);margin-bottom:4px}
.sval{font-size:17px;font-weight:700;color:var(--txt);font-family:monospace;letter-spacing:-0.02em}
/* Right: candidates panel */
#right-col{flex:1;display:flex;flex-direction:column;overflow:hidden;min-width:0}
.panel-hdr{padding:10px 16px;border-bottom:1px solid var(--bord);display:flex;align-items:center;justify-content:space-between;flex-shrink:0}
.panel-title{font-size:10px;text-transform:uppercase;letter-spacing:0.1em;font-weight:600;color:var(--mute)}
.cand-count{font-size:10px;color:var(--acc);font-family:monospace}
#scan-panel{flex:1;overflow-y:auto;padding:12px}
#scan-panel::-webkit-scrollbar{width:4px}
#scan-panel::-webkit-scrollbar-track{background:transparent}
#scan-panel::-webkit-scrollbar-thumb{background:var(--bord);border-radius:2px}
#candidates{list-style:none;display:flex;flex-direction:column;gap:6px}
.citem{padding:10px 14px;border:1px solid var(--bord);border-radius:8px;background:var(--surf);backdrop-filter:blur(8px);display:flex;align-items:center;gap:8px;transition:border-color 0.2s}
.citem:hover{border-color:var(--acc)}
.cscore{width:36px;text-align:right;font-weight:700;font-size:14px;flex-shrink:0}
.chi{color:var(--dang)}.cmd{color:var(--warn)}.clo{color:var(--succ)}
.ctype{font-size:10px;padding:2px 6px;border-radius:4px;border:1px solid var(--bord);color:var(--mute);flex-shrink:0}
.cmac{font-family:monospace;font-size:11px;color:var(--acc);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cname{color:var(--txt);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px}
.crssi{font-size:11px;color:var(--mute);font-family:monospace;flex-shrink:0}
.empty-state{text-align:center;padding:40px 16px;color:var(--mute);font-size:12px;line-height:1.8}
.empty-state svg{display:block;margin:0 auto 12px;opacity:0.3}
/* Config drawer */
#cfg{position:fixed;top:0;right:0;width:320px;height:100%;background:rgba(8,12,20,0.98);backdrop-filter:var(--blur);border-left:1px solid var(--bord);padding:20px;overflow-y:auto;z-index:200;transform:translateX(110%);transition:transform 0.3s cubic-bezier(0.4,0,0.2,1)}
#cfg.open{transform:none;box-shadow:-8px 0 32px rgba(0,0,0,0.5)}
#cfg h2{font-size:13px;font-weight:600;color:var(--txt);margin-bottom:4px}
#cfg .sub{font-size:10px;color:var(--mute);margin-bottom:16px}
.cfg-close{float:right;background:transparent;border:1px solid var(--bord);border-radius:4px;color:var(--mute);cursor:pointer;padding:3px 9px;font-size:11px;margin-top:-2px}
.cfg-close:hover{border-color:var(--dang);color:var(--dang)}
.cfg-lbl{display:block;font-size:10px;text-transform:uppercase;letter-spacing:0.05em;color:var(--mute);margin:12px 0 5px}
.cfg-inp{width:100%;background:rgba(255,255,255,0.04);border:1px solid var(--bord);border-radius:6px;color:var(--txt);padding:8px 12px;font-family:monospace;font-size:12px;outline:none;transition:0.2s}
.cfg-inp:focus{border-color:var(--acc);box-shadow:0 0 0 3px var(--accbg)}
.cfg-btn{width:100%;margin-top:12px;padding:9px;border-radius:6px;border:1px solid var(--acc);background:var(--accbg);color:var(--acc);cursor:pointer;font-size:12px;font-weight:600;font-family:inherit;transition:0.2s;letter-spacing:0.03em}
.cfg-btn:hover{background:var(--acc);color:#fff}
.cfg-btn.sec{border-color:var(--bord);color:var(--mute);background:transparent;margin-top:6px}
.cfg-btn.sec:hover{border-color:var(--txt);color:var(--txt)}
.cfg-hr{border:none;border-top:1px solid var(--bord);margin:18px 0}
pre#stats-out{font-size:9px;color:var(--mute);margin-top:10px;white-space:pre-wrap;line-height:1.5}
</style>
</head>
<body>
<header>
  <span class="logo">RADARNODE</span>
  <span class="node-tag" id="node-id">--</span>
  <div class="alarm-dot" id="led"></div>
  <span class="state-pill s-idle" id="state-badge">IDLE</span>
  <div class="hspacer"></div>
  <button class="hbtn" onclick="document.getElementById('cfg').classList.toggle('open')">CONFIG</button>
</header>
<main>
  <div id="scope-col">
    <div id="scope-wrap">
      <canvas id="scope" width="460" height="430"></canvas>
    </div>
    <div id="stat-bar">
      <div class="stat-cell"><div class="slabel">Dist</div><div class="sval" id="sd">--</div></div>
      <div class="stat-cell"><div class="slabel">Speed</div><div class="sval" id="sv">--</div></div>
      <div class="stat-cell"><div class="slabel">Angle</div><div class="sval" id="sa">--</div></div>
      <div class="stat-cell"><div class="slabel">Dir</div><div class="sval" id="sdir">--</div></div>
      <div class="stat-cell"><div class="slabel">SNR</div><div class="sval" id="ssnr">--</div></div>
    </div>
  </div>
  <div id="right-col">
    <div class="panel-hdr">
      <span class="panel-title">Scan Results</span>
      <span class="cand-count" id="ccount"></span>
    </div>
    <div id="scan-panel">
      <ul id="candidates">
        <li class="empty-state">
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="9"/><path d="M12 3v9l4 4"/></svg>
          Awaiting radar trigger
        </li>
      </ul>
    </div>
  </div>
</main>
<div id="cfg">
  <button class="cfg-close" onclick="document.getElementById('cfg').classList.remove('open')">close</button>
  <h2>Radar Config</h2>
  <p class="sub">Detection parameters</p>
  <label class="cfg-lbl">Max Distance (m)</label><input class="cfg-inp" type="number" id="c-md" min="1" max="100">
  <label class="cfg-lbl">Direction (0=away 1=towards 2=both)</label><input class="cfg-inp" type="number" id="c-dir" min="0" max="2">
  <label class="cfg-lbl">Min Speed (km/h)</label><input class="cfg-inp" type="number" id="c-ms" min="0" max="250">
  <label class="cfg-lbl">Delay Time</label><input class="cfg-inp" type="number" id="c-dl" min="0" max="255">
  <label class="cfg-lbl">Trigger Count</label><input class="cfg-inp" type="number" id="c-tr" min="1" max="10">
  <label class="cfg-lbl">SNR Level (0=high 8=low)</label><input class="cfg-inp" type="number" id="c-snr" min="0" max="8">
  <label class="cfg-lbl">Alarm Distance (m)</label><input class="cfg-inp" type="number" id="c-ad" min="1" max="100">
  <label class="cfg-lbl">Alarm Speed (m/s)</label><input class="cfg-inp" type="number" id="c-as" min="0" max="80" step="0.1">
  <button class="cfg-btn" onclick="saveConfig()">Save Config</button>
  <button class="cfg-btn sec" onclick="loadStats()">Load Stats</button>
  <pre id="stats-out"></pre>
  <div class="cfg-hr"></div>
  <h2>Network</h2>
  <p class="sub" style="margin-bottom:12px">AP settings — reboot to apply</p>
  <label class="cfg-lbl">SSID</label><input class="cfg-inp" type="text" id="c-ssid">
  <label class="cfg-lbl">Password</label><input class="cfg-inp" type="password" id="c-pass">
  <button class="cfg-btn" onclick="saveNet()">Save Network</button>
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
}).catch(()=>{});
fetch('/api/info').then(r=>r.json()).then(d=>{
  document.getElementById('node-id').textContent=d.node||'--';
}).catch(()=>{});
function saveConfig(){
  fetch('/api/radar/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({maxDist:+document.getElementById('c-md').value,
      dir:+document.getElementById('c-dir').value,minSpd:+document.getElementById('c-ms').value,
      delay:+document.getElementById('c-dl').value,trigger:+document.getElementById('c-tr').value,
      snr:+document.getElementById('c-snr').value,alarmDist:+document.getElementById('c-ad').value,
      alarmSpd:+document.getElementById('c-as').value
    })}).then(r=>r.json()).then(d=>{if(d.ok)alert('Saved');});}
function loadStats(){
  fetch('/api/radar/stats').then(r=>r.json()).then(d=>{
    document.getElementById('stats-out').textContent=JSON.stringify(d,null,2);});}
function saveNet(){
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ssid:document.getElementById('c-ssid').value,
      pass:document.getElementById('c-pass').value
    })}).then(r=>r.json()).then(d=>{if(d.ok)alert('Saved — reboot to apply');});}

const cvs=document.getElementById('scope');
const ctx=cvs.getContext('2d');
let blips=[],radarState='idle',sweepPhase=0,lastT=0;
const DECAY=5000,HALF_FOV=10,MAX_DIST=100;
const ACC='rgba(74,144,226,',SUCC='rgba(16,185,129,',DANG='rgba(239,68,68,';

const WS_R=new WebSocket('ws://'+location.host+'/ws');
const WS_S=new WebSocket('ws://'+location.host+'/scanws');

WS_R.onmessage=function(e){
  const d=JSON.parse(e.data);
  radarState=d.state||'idle';
  const W=cvs.width,H=cvs.height,cx=W/2,R=H-24;
  const dist=+d.d,ang=+d.a,spd=+d.v,snr=+d.snr;
  if(dist>0&&dist<=MAX_DIST){
    const rn=dist/MAX_DIST,ar=ang*Math.PI/180;
    blips.push({x:cx+rn*R*Math.sin(ar),y:H-rn*R*Math.cos(ar),t:performance.now(),alarm:!!d.alarm,dist,spd});
  }
  document.getElementById('sd').textContent=isNaN(dist)?'--':dist.toFixed(0)+'m';
  document.getElementById('sv').textContent=isNaN(spd)?'--':spd.toFixed(1)+'m/s';
  document.getElementById('sa').textContent=isNaN(ang)?'--':ang.toFixed(0)+'°';
  document.getElementById('sdir').textContent=d.dir>0?'▲ IN':'▼ OUT';
  document.getElementById('ssnr').textContent=isNaN(snr)?'--':snr.toFixed(0);
  document.getElementById('led').classList.toggle('on',!!d.alarm);
  const sb=document.getElementById('state-badge');
  sb.className='state-pill s-'+radarState;
  sb.textContent=radarState.toUpperCase();
};

WS_S.onmessage=function(e){
  const ev=JSON.parse(e.data);
  const ul=document.getElementById('candidates');
  const cs=ev.candidates||[];
  document.getElementById('ccount').textContent=cs.length?cs.length+' device'+(cs.length!==1?'s':''):'';
  ul.innerHTML='';
  if(!cs.length){
    ul.innerHTML='<li class="empty-state"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/><path d="M9 9h.01M15 9h.01M9.5 15a3.5 3.5 0 0 0 5 0"/></svg>No candidates in this detection</li>';
    return;}
  cs.forEach(c=>{
    const pct=Math.round(c.score*100);
    const sc=pct>70?'chi':pct>40?'cmd':'clo';
    const li=document.createElement('li');
    li.className='citem';
    li.innerHTML='<span class="cscore '+sc+'">'+pct+'%</span>'+
      '<span class="ctype">'+(c.wifi?'WiFi':'BLE')+'</span>'+
      '<span class="cmac">'+c.mac+'</span>'+
      '<span class="cname">'+(c.name||'')+'</span>'+
      '<span class="crssi">'+c.rssi+'dBm</span>';
    ul.appendChild(li);
  });
};

function frame(ts){
  requestAnimationFrame(frame);
  const dt=(ts-lastT)/1000; lastT=ts;
  const W=cvs.width,H=cvs.height,cx=W/2,R=H-24;
  const hfr=HALF_FOV*Math.PI/180;
  ctx.fillStyle='rgba(0,5,15,0.12)';ctx.fillRect(0,0,W,H);
  // sector fill
  ctx.beginPath();ctx.moveTo(cx,H);
  ctx.arc(cx,H,R,-Math.PI/2-hfr,-Math.PI/2+hfr);ctx.closePath();
  ctx.fillStyle='rgba(74,144,226,0.04)';ctx.fill();
  // range arcs
  for(let i=1;i<=4;i++){
    const ri=R*i/4;
    ctx.beginPath();ctx.arc(cx,H,ri,-Math.PI/2-hfr,-Math.PI/2+hfr);
    ctx.strokeStyle=i===4?ACC+'0.3)':ACC+'0.1)';ctx.lineWidth=1;ctx.stroke();
    ctx.fillStyle='rgba(107,122,141,0.7)';ctx.font='10px monospace';
    ctx.fillText((i*25)+'m',cx+ri*Math.sin(hfr)+5,H-ri*Math.cos(hfr)+4);
  }
  // FOV edges
  ctx.setLineDash([4,4]);ctx.lineWidth=1;
  [-1,1].forEach(s=>{
    ctx.strokeStyle=ACC+'0.25)';
    ctx.beginPath();ctx.moveTo(cx,H);ctx.lineTo(cx+R*Math.sin(s*hfr),H-R*Math.cos(s*hfr));ctx.stroke();
  });ctx.setLineDash([]);
  // center axis
  ctx.strokeStyle=ACC+'0.1)';ctx.lineWidth=1;
  ctx.beginPath();ctx.moveTo(cx,H);ctx.lineTo(cx,H-R);ctx.stroke();
  // sweep with gradient
  sweepPhase+=dt*1.4;
  const sa=Math.sin(sweepPhase)*hfr;
  const ex=cx+R*Math.sin(sa),ey=H-R*Math.cos(sa);
  const sg=ctx.createLinearGradient(cx,H,ex,ey);
  sg.addColorStop(0,ACC+'0)');sg.addColorStop(0.6,ACC+'0.15)');sg.addColorStop(1,ACC+'0.9)');
  ctx.strokeStyle=sg;ctx.lineWidth=2;
  ctx.beginPath();ctx.moveTo(cx,H);ctx.lineTo(ex,ey);ctx.stroke();
  // blips
  const now=ts;
  blips=blips.filter(b=>now-b.t<DECAY);
  blips.forEach(b=>{
    const age=(now-b.t)/DECAY,alpha=(1-age)*0.9;
    if(b.alarm){ctx.fillStyle=DANG+alpha+')';ctx.shadowColor=DANG+'0.6)';ctx.shadowBlur=14;}
    else{ctx.fillStyle=SUCC+alpha+')';ctx.shadowColor=SUCC+'0.5)';ctx.shadowBlur=8;}
    ctx.beginPath();ctx.arc(b.x,b.y,5,0,2*Math.PI);ctx.fill();
    ctx.shadowBlur=0;
  });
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
