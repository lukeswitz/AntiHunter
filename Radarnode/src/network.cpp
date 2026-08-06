#include "network.h"
#include "hardware.h"
#include <esp_wifi.h>
#include "radar.h"
#include "scanner.h"
#include "traffic_baseline.h"
// scanner.h included above — DetectionEvent/ScanCandidate types available for send functions
#include <ArduinoJson.h>
#include <AsyncJson.h>
#include <deque>
#include <map>
#include <algorithm>

// ── Mesh serial ───────────────────────────────────────────────────────────────
HardwareSerial    MeshSerial(0);   // UART0 — USB CDC handles console on both platforms
AsyncWebServer    server(80);
AsyncWebSocket    logWs("/log");
SemaphoreHandle_t serial1Mutex = nullptr;
static std::deque<String> logBuffer;  // replay buffer for late-joining log WS clients
static bool looksLikeNodeId(const String &id);

// ── Mesh peer tracking ─────────────────────────────────────────────────────────
struct MeshPeer {
    String   nodeId;
    String   nodeType;       // RADAR / DIGI / ""
    String   radarState;     // IDLE / TRIGGERED / LINGER
    String   scanState;      // Y or N
    String   gpsState;       // LOCKED / LOST / "" when the peer reports no GPS field
    float    temperature   = 0.0f;
    uint32_t uptime        = 0;
    uint32_t detections    = 0;
    uint32_t alarms        = 0;
    uint32_t lastHeartbeat = 0;
};
static std::map<String, MeshPeer> meshPeers;
static SemaphoreHandle_t          meshPeersMutex = nullptr;

static const uint32_t MESH_PEER_TIMEOUT_MS   = 900000;
static const size_t   MESH_PEER_MAX          = 64;
static const uint32_t MESH_STATUS_POLL_MS    = 120000;

static void prunePeersLocked() {
    uint32_t now = millis();
    for (auto it = meshPeers.begin(); it != meshPeers.end(); ) {
        if ((now - it->second.lastHeartbeat) > MESH_PEER_TIMEOUT_MS) it = meshPeers.erase(it);
        else ++it;
    }
    while (meshPeers.size() > MESH_PEER_MAX) {
        auto oldest = std::min_element(meshPeers.begin(), meshPeers.end(),
            [](const std::pair<const String, MeshPeer> &a, const std::pair<const String, MeshPeer> &b) {
                return a.second.lastHeartbeat < b.second.lastHeartbeat;
            });
        if (oldest == meshPeers.end()) break;
        meshPeers.erase(oldest);
    }
}

// ── Web UI ─────────────────────────────────────────────────────────────────────
static const char RADAR_UI_HTML[] PROGMEM = R"=====(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>RadarNode</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,"SF Pro Text","Segoe UI",sans-serif;height:100vh;height:100dvh;overflow:hidden}
body{display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:8px;padding:4px 12px;border-bottom:1px solid #21262d;flex-shrink:0;min-height:34px;background:#0d1117}
.logo{font-size:11px;font-weight:700;letter-spacing:.1em;color:#c9d1d9}
.node-tag{font-size:9px;color:#adbac7;font-family:monospace}
.hsp{flex:1}
.alarm-dot{width:8px;height:8px;border-radius:50%;background:#21262d;transition:all .2s;flex-shrink:0}
.alarm-dot.on{background:#f0883e;box-shadow:0 0 8px rgba(240,136,62,.7)}
.state-pill{font-size:7px;letter-spacing:.1em;border:1px solid;padding:1px 6px;border-radius:2px}
.s-idle{color:#adbac7;border-color:#8b949e}
.s-triggered{color:#e3b341;border-color:#6e5a15;background:#1a1500}
.s-linger{color:#58a6ff;border-color:#1f4070;background:#0a1628}
.hbtn{padding:4px 12px;border-radius:4px;border:1px solid #30363d;background:transparent;color:#c9d1d9;cursor:pointer;font-size:11px;font-weight:500;font-family:inherit;letter-spacing:.04em}
.hbtn:hover{border-color:#484f58;background:#161b22}
.hbtn:disabled{opacity:.5;cursor:default}
.hbtn:hover{border-color:#58a6ff;color:#58a6ff}
main{flex:1;display:flex;overflow:hidden;min-height:0}
.lcol{width:240px;flex-shrink:0;display:flex;flex-direction:column;background:#0d1117;min-height:0}
.scope-wrap{flex:1;min-height:0;position:relative;background:#080d12;overflow:hidden}
.scope-wrap svg{position:absolute;inset:0;width:100%;height:100%}
.ss{display:grid;grid-template-columns:1fr 1fr 1fr;gap:1px;background:#21262d;flex-shrink:0}
.sc{background:#0d1117;padding:4px 8px}
.sc-l{font-size:8px;text-transform:uppercase;letter-spacing:.1em;color:#8b949e;line-height:1.2}
.sc-v{font-size:16px;font-weight:300;color:#c9d1d9;line-height:1.2;white-space:nowrap;overflow:hidden;font-family:monospace}
.sc-v.hi{color:#e8e8e8;font-weight:500}
.sc-v.alm{color:#f0883e;font-weight:700;font-size:14px}
.sc-v.sm{font-size:13px}
.sc-v.dim{color:#8b949e}
.rh{width:4px;flex-shrink:0;background:#0d1117;border-left:1px dashed #21262d;cursor:col-resize}
.rcol{flex:1;display:flex;flex-direction:column;min-height:0;background:#0d1117}
.rscroll{flex:1;min-height:0;overflow-y:auto}
.rscroll::-webkit-scrollbar{width:3px}
.rscroll::-webkit-scrollbar-thumb{background:#30363d;border-radius:2px}
.sh{display:flex;align-items:center;gap:4px;padding:0 10px;min-height:28px;border-bottom:1px solid #21262d;flex-shrink:0}
.sh-l{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:#adbac7;flex:1}
.sh-r{font-size:11px;color:#adbac7}
.sh-r.live{color:#58a6ff}
.sr{display:flex;align-items:center;gap:4px;padding:0 10px;height:20px;border-bottom:1px solid #161b22;font-family:monospace;font-size:12px}
.si{width:6px;height:6px;border-radius:50%;flex-shrink:0}
.sp2{font-size:12px;min-width:34px;color:#adbac7;font-weight:300}
.sp2.hi{color:#c9d1d9;font-weight:600}
.st{font-size:10px;border:1px solid #30363d;color:#adbac7;padding:0 3px;border-radius:1px;min-width:38px;text-align:center;line-height:1.6}
.sm2{font-size:11px;color:#adbac7;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sn2{font-size:11px;color:#adbac7;flex-shrink:0;max-width:80px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.smf{font-size:10px;color:#7d8590;border:1px solid #30363d;border-radius:2px;padding:0 3px;flex-shrink:0;max-width:64px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ss2{font-size:11px;color:#adbac7;flex-shrink:0}
.sr .ctid{font-size:10px;color:#f0883e;flex-shrink:0}
.sr.mov{background:#1c1207;border-left:2px solid #f0883e;padding-left:8px}
.sr.mov .sm2{color:#f0c896;font-weight:600}
.sdir{font-size:12px;font-weight:700;flex-shrink:0;width:11px;text-align:center;line-height:1}
.sdir.app{color:#f85149}
.sdir.rec{color:#58a6ff}
.st.wifi{color:#58a6ff;border-color:#1f3a5f}
.st.ble{color:#bc8cff;border-color:#3a2f5f}
.sbars{display:inline-flex;align-items:flex-end;gap:1px;height:11px;flex-shrink:0}
.sbars i{width:2px;background:#30363d;display:inline-block}
.sbars i:nth-child(1){height:3px}
.sbars i:nth-child(2){height:5px}
.sbars i:nth-child(3){height:8px}
.sbars i:nth-child(4){height:11px}
.sbars i.on{background:#3fb950}
.ss2{min-width:30px;text-align:right}
.gtabs{display:flex;background:#080d12;border-bottom:1px solid #21262d;height:32px}
.gtab{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;font-size:10px;color:#adbac7;letter-spacing:.06em;text-transform:uppercase;cursor:pointer;border-bottom:1px solid transparent;padding:2px 0}
.gtab svg{opacity:.5}
.gtab.act{color:#c9d1d9;border-bottom:1px solid #388bfd}
.gtab.act svg{opacity:1}
.gbody{padding:6px 8px}
.gchart{width:100%;height:44px;display:block}
.g-foot{display:flex;justify-content:space-between;font-size:11px;color:#adbac7;margin-top:3px}
.g-legend{font-size:11px;color:#adbac7;margin-top:2px}
.g-legend span{margin-right:7px}
.traf{padding:2px 10px 4px}
.tstat{display:flex;gap:10px;padding:3px 0 5px}
.tsi{display:flex;flex-direction:column}
.tsi-l{font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:#adbac7;line-height:1.2}
.tsi-v{font-size:15px;font-weight:300;color:#adbac7;line-height:1.1;font-family:monospace}
.tsi-v.hi{color:#c9d1d9}
.tr-row{height:20px;display:flex;align-items:center;gap:6px;padding:0 10px;border-bottom:1px solid #161b22}
.tr-lbl{font-size:12px;color:#adbac7;min-width:110px}
.tr-val{font-size:12px;color:#adbac7;text-align:right;min-width:44px;font-family:monospace}
.tr-val.hi{color:#c9d1d9}
.tr-track{flex:1;height:4px;border-radius:2px;background:#161b22;overflow:hidden}
.tr-fill{height:100%;border-radius:2px;transition:width .6s}
.tf-phys{background:linear-gradient(90deg,#243a24,#386838)}
.tf-dev{background:linear-gradient(90deg,#1e3060,#3060b0)}
.dr{display:flex;align-items:center;gap:5px;padding:0 10px;height:20px;border-bottom:1px solid #161b22;font-size:13px}
.dd{width:7px;height:7px;border-radius:50%;background:#21262d;flex-shrink:0}
.dc{flex:1;color:#adbac7;font-family:monospace}
.da{color:#adbac7}
.lr{display:flex;align-items:center;gap:4px;padding:0 10px;height:20px;border-bottom:1px solid #161b22;cursor:pointer;font-family:monospace;font-size:12px}
.lr:hover{background:#0a0f14}
.lr-hl{background:rgba(88,166,255,.15)!important;transition:background .8s}
.lr-sel{background:rgba(227,179,65,.07)!important;border-left:2px solid rgba(227,179,65,.5)}
.lt{min-width:46px;color:#adbac7;font-size:11px;flex-shrink:0}
.ld{color:#adbac7;flex:1}
.lc{color:#c9d1d9;flex-shrink:0}
.la2{color:#f0883e;font-weight:700;font-size:11px;flex-shrink:0;min-width:30px;text-align:right}
.lct{color:#adbac7;min-width:22px;text-align:right;font-size:11px;flex-shrink:0}
.lr-chev{color:#adbac7;flex-shrink:0;margin-left:2px;transition:transform .15s;font-size:11px}
.lr.open .lr-chev{transform:rotate(90deg)}
.lexp{display:none;background:rgba(0,5,15,.4);border-bottom:1px solid #161b22}
.lr.open+.lexp{display:block}
.lexp-inner{padding:4px 10px 4px 30px;display:flex;flex-direction:column;gap:2px}
.lexp-c{font-family:monospace;font-size:12px;color:#adbac7;display:flex;gap:6px}
.lexp-mac{color:#58a6ff}
.lexp-score{color:#c9d1d9}
.lexp-name{color:#adbac7}
.lexp-empty{font-size:12px;color:#adbac7;font-style:italic;padding:2px 0}
.gchart-empty{display:none;text-align:center;font-size:11px;color:#adbac7;padding:14px 0}
#cfg{position:fixed;top:0;right:0;width:320px;height:100%;background:rgba(8,12,20,.98);border-left:1px solid #21262d;padding:16px;overflow-y:auto;z-index:200;transform:translateX(110%);transition:transform .3s cubic-bezier(.4,0,.2,1)}
#cfg.open{transform:none;box-shadow:-8px 0 32px rgba(0,0,0,.5)}
#cfg h2{font-size:12px;font-weight:600;color:#c9d1d9;margin-bottom:4px}
#cfg .sub{font-size:10px;color:#adbac7;margin-bottom:14px}
.cfg-close{float:right;background:transparent;border:1px solid #21262d;border-radius:3px;color:#adbac7;cursor:pointer;padding:2px 8px;font-size:10px}
.cfg-close:hover{border-color:#f0883e;color:#f0883e}
.cfg-lbl{display:block;font-size:10px;text-transform:uppercase;letter-spacing:.05em;color:#adbac7;margin:10px 0 4px}
.cfg-inp{width:100%;background:rgba(255,255,255,.04);border:1px solid #21262d;border-radius:4px;color:#c9d1d9;padding:6px 10px;font-family:monospace;font-size:11px;outline:none}
.cfg-inp:focus{border-color:#58a6ff;box-shadow:0 0 0 2px rgba(88,166,255,.15)}
.cfg-btn{width:100%;margin-top:10px;padding:7px;border-radius:4px;border:1px solid #58a6ff;background:rgba(88,166,255,.1);color:#58a6ff;cursor:pointer;font-size:11px;font-weight:600;font-family:inherit;letter-spacing:.03em}
.cfg-btn:hover{background:#58a6ff;color:#fff}
.cfg-btn.sec{border-color:#21262d;color:#adbac7;background:transparent;margin-top:6px}
.cfg-btn.sec:hover{border-color:#c9d1d9;color:#c9d1d9}
.cfg-hr{border:none;border-top:1px solid #21262d;margin:14px 0}
pre#stats-out{font-size:9px;color:#adbac7;margin-top:8px;white-space:pre-wrap;line-height:1.5}
@keyframes dp{0%,100%{opacity:.75}50%{opacity:1}}
@keyframes trR{0%{stroke-dashoffset:55;opacity:0}15%{opacity:1}85%{opacity:.7}100%{stroke-dashoffset:0;opacity:0}}
@keyframes trL{0%{stroke-dashoffset:-55;opacity:0}15%{opacity:1}85%{opacity:.7}100%{stroke-dashoffset:0;opacity:0}}
.trR{animation:trR 2.4s ease-in-out infinite}
.trL{animation:trL 2.4s ease-in-out infinite}
.tdot{transition:opacity .5s}
.tdot.stale{opacity:.25}
.ghost{opacity:.4}
</style>
</head>
<body>
<header>
  <span class="logo">RADARNODE</span>
  <span class="node-tag" id="node-id">--</span>
  <div class="alarm-dot" id="led"></div>
  <span class="state-pill s-idle" id="state-badge">IDLE</span>
  <span class="state-pill" id="bl-badge" style="display:none;background:#3a2e0a;color:#e3b341;border:1px solid #5a4a1a">BASELINE</span>
  <div class="hsp"></div>
  <button class="hbtn" onclick="document.getElementById('cfg').classList.toggle('open')">CONFIG</button>
</header>
<main>
  <div class="lcol" id="lcol">
    <div class="ss">
      <div class="sc"><div class="sc-l">Dist</div><div class="sc-v dim" id="sd">--</div></div>
      <div class="sc"><div class="sc-l">Class</div><div class="sc-v dim sm" id="scls">--</div></div>
      <div class="sc"><div class="sc-l">Deg</div><div class="sc-v dim sm" id="sang">--</div></div>
    </div>
    <div class="ss">
      <div class="sc"><div class="sc-l">Speed</div><div class="sc-v dim" id="sv">--</div></div>
      <div class="sc"><div class="sc-l">Dir</div><div class="sc-v dim sm" id="sdir">--</div></div>
      <div class="sc"><div class="sc-l">SNR</div><div class="sc-v dim sm" id="ssnr">--</div></div>
    </div>
    <div class="scope-wrap">
      <svg id="scope" viewBox="0 0 220 322" preserveAspectRatio="xMidYMid meet">
        <defs>
          <clipPath id="fn1"><polygon points="110,320 54,0 166,0"/></clipPath>
          <filter id="glo" x="-150%" y="-150%" width="400%" height="400%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
        </defs>
        <polygon points="110,320 54,0 166,0" fill="#050d14" opacity=".85"/>
        <g clip-path="url(#fn1)">
          <circle cx="110" cy="320" r="70"  fill="none" stroke="#35597d" stroke-width=".9"/>
          <circle cx="110" cy="320" r="140" fill="none" stroke="#35597d" stroke-width=".9"/>
          <circle cx="110" cy="320" r="210" fill="none" stroke="#35597d" stroke-width=".9"/>
          <circle cx="110" cy="320" r="280" fill="none" stroke="#35597d" stroke-width=".9"/>
        </g>
        <line x1="110" y1="320" x2="54"  y2="0" stroke="#35597d" stroke-width=".9"/>
        <line x1="110" y1="320" x2="166" y2="0" stroke="#35597d" stroke-width=".9"/>
        <line x1="110" y1="320" x2="110" y2="0" stroke="#29456a" stroke-width=".7" stroke-dasharray="3,6"/>
        <text x="114" y="253" font-size="6" fill="#adbac7" font-family="monospace">25m</text>
        <text x="114" y="183" font-size="6" fill="#adbac7" font-family="monospace">50m</text>
        <text x="114" y="113" font-size="6" fill="#adbac7" font-family="monospace">75m</text>
        <text x="114" y="43"  font-size="6" fill="#adbac7" font-family="monospace">100m</text>
        <g id="hist-trails"></g>
        <g id="pinned-trail"></g>
        <g id="live-trail"></g>
        <g id="sec-dots"></g>
        <circle id="ghost" cx="110" cy="295" r="4" fill="none" stroke="#3a5a6a" stroke-width=".8" stroke-dasharray="2,3" class="ghost" style="display:none"/>
        <circle id="tdot" cx="110" cy="295" r="5" fill="#3fb950" filter="url(#glo)" class="tdot" style="display:none"/>
        <g id="callout" style="display:none">
          <line id="co-trace" x1="110" y1="295" x2="168" y2="295" stroke="#1e4a70" stroke-width=".8" stroke-dasharray="4 8"/>
          <polygon id="co-poly" points="168,295 175,282.5 218,282.5 218,307.5 175,307.5" fill="#07111a" stroke="#1e4a70" stroke-width=".8"/>
          <line id="co-top" x1="175" y1="282.5" x2="218" y2="282.5" stroke="#2a5a80" stroke-width="1.2"/>
          <text id="co-cls" x="178" y="297" font-size="9" fill="#e0e0e0" font-family="monospace" font-weight="700">--</text>
          <text id="co-info" x="178" y="308" font-size="8" fill="#adbac7" font-family="monospace">--</text>
        </g>
      </svg>
    </div>
  </div>
  <div class="rh" id="rh"></div>
  <div class="rcol">
    <div class="rscroll">
      <div class="sh" id="sec-scan"><span class="sh-l">Wireless Scan</span><button id="scanBtn" class="hbtn" style="margin-right:8px">SCAN</button><span class="sh-r" id="ccount"></span></div>
      <div id="candidates"></div>
      <div class="sh"><span class="sh-l">Activity</span></div>
      <div class="gtabs" id="gtabs">
        <div class="gtab act" onclick="switchTab(this,'tab-timeline')">
          <svg width="28" height="12" viewBox="0 0 28 12"><rect x="0" y="8" width="3" height="4" fill="#2d5a2d"/><rect x="4" y="2" width="3" height="10" fill="#8b4513"/><rect x="8" y="5" width="3" height="7" fill="#2d5a2d"/><rect x="12" y="9" width="3" height="3" fill="#2d5a2d"/><rect x="16" y="0" width="3" height="12" fill="#8b4513"/><rect x="20" y="6" width="3" height="6" fill="#4a4020"/><rect x="24" y="4" width="3" height="8" fill="#2d5a2d"/></svg>
          <span>Timeline</span>
        </div>
        <div class="gtab" onclick="switchTab(this,'tab-heatmap')">
          <svg width="28" height="12" viewBox="0 0 28 12"><rect x="0" y="0" width="5" height="5" fill="#1a3a1a"/><rect x="6" y="0" width="5" height="5" fill="#235a23"/><rect x="12" y="0" width="5" height="5" fill="#2d7a2d"/><rect x="18" y="0" width="5" height="5" fill="#8b4513"/><rect x="24" y="0" width="4" height="5" fill="#235a23"/><rect x="0" y="7" width="5" height="5" fill="#235a23"/><rect x="6" y="7" width="5" height="5" fill="#b55a1a"/><rect x="12" y="7" width="5" height="5" fill="#2d7a2d"/><rect x="18" y="7" width="5" height="5" fill="#235a23"/><rect x="24" y="7" width="4" height="5" fill="#8b4513"/></svg>
          <span>Heatmap</span>
        </div>
        <div class="gtab" onclick="switchTab(this,'tab-distance')">
          <svg width="28" height="12" viewBox="0 0 28 12"><polyline points="0,8 4,7 8,5 12,6 16,3 20,4 24,1 28,2" fill="none" stroke="#2a5a8a" stroke-width="1.5" stroke-linejoin="round"/><circle cx="16" cy="3" r="1.5" fill="#8b4513"/><circle cx="24" cy="1" r="1.5" fill="#8b4513"/></svg>
          <span>Distance</span>
        </div>
      </div>
      <div class="gbody" id="tab-timeline">
        <svg class="gchart" id="chart-timeline" viewBox="0 0 220 44" preserveAspectRatio="none"></svg>
        <div class="gchart-empty" id="chart-timeline-empty">no data</div>
        <div class="g-foot"><span>-11h</span><span>Now</span></div>
        <div class="g-legend"><span style="color:#3fb950">normal</span><span style="color:#f0883e">alarm</span></div>
      </div>
      <div class="gbody" id="tab-heatmap" style="display:none">
        <svg class="gchart" id="chart-heatmap" viewBox="0 0 220 34" preserveAspectRatio="none"></svg>
        <div class="gchart-empty" id="chart-heatmap-empty">insufficient data</div>
        <div class="g-foot"><span>oldest</span><span style="color:#adbac7">hour x day</span><span>newest</span></div>
        <div class="g-legend"><span style="color:#3fb950">detections</span><span style="color:#f0883e">alarms</span></div>
      </div>
      <div class="gbody" id="tab-distance" style="display:none">
        <svg class="gchart" id="chart-distance" viewBox="0 0 220 44" preserveAspectRatio="none"></svg>
        <div class="gchart-empty" id="chart-distance-empty">no data</div>
        <div class="g-foot"><span>100m</span><span style="color:#58a6ff">50m</span><span>0m</span></div>
        <div class="g-legend"><span style="color:#58a6ff">distance</span><span style="color:#f0883e">alarm</span></div>
      </div>
      <div class="sh"><span class="sh-l">Traffic Baseline</span><span class="sh-r" id="traf-state" style="color:#adbac7">NO BASELINE</span></div>
      <div class="traf">
        <div class="tstat">
          <div class="tsi"><div class="tsi-l">Det/min</div><div class="tsi-v" id="traf-dpm">--</div></div>
          <div class="tsi"><div class="tsi-l">Devices</div><div class="tsi-v" id="traf-devn">--</div></div>
        </div>
        <div class="tr-row"><span class="tr-lbl">Physical presence</span><div class="tr-track"><div class="tr-fill tf-phys" id="traf-phys" style="width:0%"></div></div><span class="tr-val" id="traf-phys-pct">--</span></div>
        <div class="tr-row"><span class="tr-lbl">Device traffic</span><div class="tr-track"><div class="tr-fill tf-dev" id="traf-dev" style="width:0%"></div></div><span class="tr-val" id="traf-dev-pct">--</span></div>
      </div>
      <div class="sh"><span class="sh-l">DiGI Mesh</span><button id="meshStatusBtn" class="hbtn" style="margin-right:8px">Ping Nodes</button><span class="sh-r" id="mesh-cnt">--</span></div>
      <div id="mesh-list"></div>
      <div class="sh" id="sec-log">
        <span class="sh-l">Detection Log</span>
        <span class="sh-r" id="dlog-cnt">0</span>
        <a href="/api/detlog.jsonl" download style="font-size:9px;color:#adbac7;text-decoration:none;border:1px solid #21262d;border-radius:2px;padding:0 4px;margin-left:6px">DL</a>
        <button class="hbtn" style="font-size:9px;padding:0 6px;margin-left:4px" onclick="clearDetLog()">CLR</button>
      </div>
      <div id="det-log"></div>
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
  <p class="sub" style="margin-bottom:10px">AP settings -- reboot to apply</p>
  <label class="cfg-lbl">SSID</label><input class="cfg-inp" type="text" id="c-ssid">
  <label class="cfg-lbl">Password</label><input class="cfg-inp" type="password" id="c-pass">
  <button class="cfg-btn" onclick="saveNet()">Save Network</button>
  <div class="cfg-hr"></div>
  <h2>Traffic Baseline</h2>
  <p class="sub">Learn ambient traffic, then monitor for changes</p>
  <label class="cfg-lbl">Duration (minutes)</label>
  <input class="cfg-inp" type="number" id="bl-dur" min="1" max="60" value="5">
  <button class="cfg-btn" id="bl-btn" onclick="toggleBaseline()">Start Baseline</button>
  <div id="bl-progress" style="display:none;font-size:11px;color:#e3b341;margin-top:6px">
    Learning... <span id="bl-elapsed">0</span>s / <span id="bl-total">0</span>s
  </div>
  <div class="cfg-hr"></div>
  <h2>Display</h2>
  <button class="cfg-btn" id="privacy-btn" onclick="togglePrivacy()"></button>
  <div class="cfg-hr"></div>
  <h2>Device</h2>
  <button class="cfg-btn sec" onclick="if(confirm('Reboot device?'))fetch('/api/restart',{method:'POST'})">Reboot Device</button>
</div>
<script>
var OX=110,OY=320,SCALE=280/100,MAX_DIST=100;
var radarState='idle',snrEma=null,lastWsTime=0,lastDist=0,lastAng=0;
var privacyMode=localStorage.getItem('privacyMode')==='1';
var lastCandidates=null,lastStats=null,pinnedTrack=null;
var detLog=[],trackPoints=[],lastDetectionTrack=[],blLearning=false,lastClearTime=null,lastDetTime=0;
var WS_R,WS_S;

fetch('/api/radar/config').then(function(r){return r.json()}).then(function(d){
  document.getElementById('c-md').value=d.maxDist;
  document.getElementById('c-dir').value=d.dir;
  document.getElementById('c-ms').value=d.minSpd;
  document.getElementById('c-dl').value=d.delay;
  document.getElementById('c-tr').value=d.trigger;
  document.getElementById('c-snr').value=d.snr;
  document.getElementById('c-ad').value=d.alarmDist;
  document.getElementById('c-as').value=d.alarmSpd;
}).catch(function(){});
fetch('/api/info').then(function(r){return r.json()}).then(function(d){
  document.getElementById('node-id').textContent=d.node||'--';
}).catch(function(){});

function saveConfig(){
  fetch('/api/radar/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({maxDist:+document.getElementById('c-md').value,
      dir:+document.getElementById('c-dir').value,minSpd:+document.getElementById('c-ms').value,
      delay:+document.getElementById('c-dl').value,trigger:+document.getElementById('c-tr').value,
      snr:+document.getElementById('c-snr').value,alarmDist:+document.getElementById('c-ad').value,
      alarmSpd:+document.getElementById('c-as').value
    })}).then(function(r){return r.json()}).then(function(d){if(d.ok)alert('Saved')});}
function renderStats(d){
  var txt=JSON.stringify(d,null,2);
  if(privacyMode){
    txt=txt.replace(/\b([A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}\b/g,'XX:XX');
    txt=txt.replace(/"name"\s*:\s*"[^"]*"/g,'"name": "REDACTED"');
    txt=txt.replace(/"ssid"\s*:\s*"[^"]*"/g,'"ssid": "REDACTED"');
  }
  document.getElementById('stats-out').textContent=txt;
}
function loadStats(){
  fetch('/api/radar/stats').then(function(r){return r.json()}).then(function(d){lastStats=d;renderStats(d)});}
function saveNet(){
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ssid:document.getElementById('c-ssid').value,
      pass:document.getElementById('c-pass').value
    })}).then(function(r){return r.json()}).then(function(d){if(d.ok)alert('Saved -- reboot to apply')});}
function updatePrivacyBtn(){
  var btn=document.getElementById('privacy-btn');
  if(!btn)return;
  if(privacyMode){btn.textContent='Redact: ON';btn.style.background='#1a3a1a';btn.style.borderColor='#3fb950';btn.style.color='#3fb950';}
  else{btn.textContent='Redact: OFF';btn.style.background='transparent';btn.style.borderColor='#21262d';btn.style.color='#484f58';}
}
function togglePrivacy(){
  privacyMode=!privacyMode;
  localStorage.setItem('privacyMode',privacyMode?'1':'0');
  updatePrivacyBtn();
  if(lastCandidates)renderCandidates(lastCandidates);
  if(lastStats)renderStats(lastStats);
}

function targetSVG(dist,ang){
  var r=dist*SCALE;
  var a=ang*Math.PI/180;
  return{x:OX+r*Math.sin(a),y:OY-r*Math.cos(a)};
}

function updateSVGTarget(dist,ang,alarm,cls,spd){
  var dot=document.getElementById('tdot');
  var ghost=document.getElementById('ghost');
  var co=document.getElementById('callout');
  if(dist<=0||dist>MAX_DIST){dot.style.display='none';return;}
  var p=targetSVG(dist,ang);
  dot.setAttribute('cx',p.x);
  dot.setAttribute('cy',p.y);
  dot.setAttribute('fill',alarm?'#f0883e':'#3fb950');
  dot.style.display='';
  dot.classList.remove('stale');
  ghost.setAttribute('cx',p.x);
  ghost.setAttribute('cy',p.y);
  ghost.style.display='none';
  var clsMap=['--','PERSON','VEHICLE'];
  var clsName=clsMap[cls]||'--';
  var info=dist.toFixed(0)+'m '+(spd*3.6).toFixed(0)+'k/h';
  var onRight=ang>=0;
  var cy=p.y;
  var poly,topLine,clsX,infoX;
  if(onRight){
    poly='168,'+cy+' 175,'+(cy-12.5)+' 218,'+(cy-12.5)+' 218,'+(cy+12.5)+' 175,'+(cy+12.5);
    topLine={x1:175,y1:cy-12.5,x2:218,y2:cy-12.5};
    clsX=178;infoX=178;
  }else{
    poly='52,'+cy+' 45,'+(cy-12.5)+' 2,'+(cy-12.5)+' 2,'+(cy+12.5)+' 45,'+(cy+12.5);
    topLine={x1:2,y1:cy-12.5,x2:45,y2:cy-12.5};
    clsX=5;infoX=5;
  }
  document.getElementById('co-poly').setAttribute('points',poly);
  document.getElementById('co-poly').setAttribute('stroke',alarm?'#8b4513':'#1e4a70');
  var tl=document.getElementById('co-top');
  tl.setAttribute('x1',topLine.x1);tl.setAttribute('y1',topLine.y1);
  tl.setAttribute('x2',topLine.x2);tl.setAttribute('y2',topLine.y2);
  tl.setAttribute('stroke',alarm?'#f0883e':'#2a5a80');
  var clsEl=document.getElementById('co-cls');
  clsEl.setAttribute('x',clsX);clsEl.setAttribute('y',cy-1);clsEl.textContent=clsName;
  clsEl.setAttribute('fill',alarm?'#e0e0e0':'#a8b8c8');
  var infoEl=document.getElementById('co-info');
  infoEl.setAttribute('x',infoX);infoEl.setAttribute('y',cy+10);
  infoEl.textContent=alarm?info+' ALM':info;
  infoEl.setAttribute('fill',alarm?'#f0883e':'#4a8aaa');
  var tr=document.getElementById('co-trace');
  tr.setAttribute('x1',p.x.toFixed(1));
  tr.setAttribute('y1',p.y.toFixed(1));
  tr.setAttribute('x2',onRight?'168':'52');
  tr.setAttribute('y2',cy.toFixed(1));
  tr.setAttribute('stroke',alarm?'#f0883e':'#3a6a8a');
  tr.setAttribute('class','');
  tr.getBoundingClientRect();
  tr.setAttribute('class',onRight?'trR':'trL');
  co.style.display='';
}

function connectWsR(){
  WS_R=new WebSocket('ws://'+location.host+'/ws');
  WS_R.onclose=function(){setTimeout(connectWsR,1500)};
  WS_R.onerror=function(){WS_R.close()};
  WS_R.onmessage=wsRMsg;
}
function connectWsS(){
  WS_S=new WebSocket('ws://'+location.host+'/scanws');
  WS_S.onclose=function(){setTimeout(connectWsS,1500)};
  WS_S.onerror=function(){WS_S.close()};
  WS_S.onmessage=wsSMsg;
}
var scanBusy=false;
function setScanBtn(state){
  var b=document.getElementById('scanBtn');if(!b)return;
  if(state==='run'){b.disabled=true;b.textContent='SCANNING';}
  else if(state==='busy'){b.disabled=true;b.textContent='BUSY';setTimeout(function(){setScanBtn('idle');},1500);}
  else{b.disabled=false;b.textContent='SCAN';}
}
document.getElementById('scanBtn').onclick=function(){
  if(blLearning)return;
  if(scanBusy)return;scanBusy=true;setScanBtn('run');
  fetch('/api/scan',{method:'POST'}).then(function(r){
    if(r.status===409){scanBusy=false;setScanBtn('busy');}
  }).catch(function(){scanBusy=false;setScanBtn('idle');});
  setTimeout(function(){scanBusy=false;setScanBtn('idle');},9000);
};
connectWsR();
connectWsS();
fetch('/api/events').then(function(r){return r.json()}).then(function(res){
  detLog=(res.data||res).reverse();
  renderDetLog();
  renderGraphs();
}).catch(function(){});

function wsRMsg(e){
  var d=JSON.parse(e.data);
  radarState=d.state||'idle';
  lastWsTime=performance.now();
  var dist=+d.d,ang=+d.a,spd=+d.v,snr=+d.snr,cls=+d.cls||0;
  lastDist=dist;lastAng=ang;
  if(dist>0&&dist<=MAX_DIST){
    lastDetTime=performance.now();
    var p=targetSVG(dist,ang);
    if(trackPoints.length===0){lastDetectionTrack=[];}
    var tp={x:p.x,y:p.y,t:performance.now(),alarm:!!d.alarm,dist:dist,ang:ang,spd:spd,cls:cls,ts:d.t||0};
    trackPoints.push(tp);
    if(trackPoints.length>40)trackPoints.shift();
    lastDetectionTrack.push({x:p.x,y:p.y,alarm:!!d.alarm,dist:dist,ang:ang,spd:spd,cls:cls});
    if(lastDetectionTrack.length>80)lastDetectionTrack.shift();
  }
  updateSVGTarget(dist,ang,!!d.alarm,cls,spd);
  renderSecDots(d.tgts,dist,ang);
  renderLiveTrail();
  if(dist>0&&dist<=MAX_DIST){
    var sdEl=document.getElementById('sd');
    sdEl.textContent=dist.toFixed(0)+'m';
    sdEl.className='sc-v hi';
    var svEl=document.getElementById('sv');
    svEl.textContent=(spd*3.6).toFixed(0)+'km/h';
    svEl.className='sc-v';
    var sdirEl=document.getElementById('sdir');
    sdirEl.textContent=d.dir>0?'TOWARD':d.dir<0?'AWAY':'--';
    sdirEl.className='sc-v sm'+(d.dir===0?' dim':'');
    snrEma=isNaN(snr)?snrEma:(snrEma===null?snr:0.7*snrEma+0.3*snr);
    var ssnrEl=document.getElementById('ssnr');
    ssnrEl.textContent=snrEma===null?'--':Math.round(snrEma);
    ssnrEl.className='sc-v sm'+(snrEma===null?' dim':'');
    var clsMap=['--','PERSON','VEHICLE'];
    var clsColors=['#30363d','#3fb950','#f0883e','#e3b341'];
    var clsEl=document.getElementById('scls');
    clsEl.textContent=clsMap[cls]||'--';
    clsEl.style.color=clsColors[cls]||'#30363d';
    clsEl.className='sc-v sm'+(cls===0?' dim':' hi');
    var sangEl=document.getElementById('sang');
    sangEl.textContent=isNaN(ang)?'--':ang.toFixed(1)+'\u00b0';
    sangEl.className='sc-v sm'+(isNaN(ang)?' dim':'');
  }
  document.getElementById('led').classList.toggle('on',!!d.alarm);
  var sb=document.getElementById('state-badge');
  sb.className='state-pill s-'+radarState;
  sb.textContent=radarState.toUpperCase();
}

setInterval(function(){
  var now=performance.now();
  if(now-lastWsTime>3000&&lastWsTime>0){
    var dot=document.getElementById('tdot');
    var ghost=document.getElementById('ghost');
    dot.classList.add('stale');
    if(lastDist>0&&lastDist<=MAX_DIST){ghost.style.display='';}
    renderLiveTrail();
  }
  if(lastDetTime>0&&now-lastDetTime>60000){
    lastDetTime=0;snrEma=null;
    ['sd','scls','sang','sv','sdir','ssnr'].forEach(function(id){
      var el=document.getElementById(id);if(el){el.textContent='--';el.classList.remove('hi');}
    });
  }
},1000);

function renderSecDots(tgts,pd,pa){
  var g=document.getElementById('sec-dots');
  if(!g)return;
  if(!tgts||!tgts.length){g.innerHTML='';return;}
  var clsCol=['#8b949e','#3fb950','#f0883e'];
  var h='';
  for(var i=0;i<tgts.length;i++){
    var dd=+tgts[i].d,aa=+tgts[i].a;
    if(dd<=0||dd>MAX_DIST)continue;
    if(Math.abs(dd-pd)<0.5&&Math.abs(aa-pa)<0.5)continue;
    var p=targetSVG(dd,aa);
    var col=tgts[i].alarm?'#f0883e':(clsCol[+tgts[i].cls||0]||'#8b949e');
    h+='<circle cx="'+p.x.toFixed(1)+'" cy="'+p.y.toFixed(1)+'" r="3.5" fill="'+col+'" opacity="0.85"/>';
  }
  g.innerHTML=h;
}

function renderLiveTrail(){
  var g=document.getElementById('live-trail');
  if(!g)return;
  var now=performance.now();
  trackPoints=trackPoints.filter(function(p){return now-p.t<5000;});
  if(trackPoints.length<2){g.innerHTML='';return;}
  var h='';
  for(var i=1;i<trackPoints.length;i++){
    var p0=trackPoints[i-1],p1=trackPoints[i];
    var age=(now-p1.t)/5000,alpha=((1-age)*0.7).toFixed(2);
    var col=p1.alarm?'rgba(240,136,62,'+alpha+')':'rgba(63,185,80,'+alpha+')';
    h+='<line x1="'+p0.x.toFixed(1)+'" y1="'+p0.y.toFixed(1)+'" x2="'+p1.x.toFixed(1)+'" y2="'+p1.y.toFixed(1)+'" stroke="'+col+'" stroke-width="1.5"/>';
  }
  g.innerHTML=h;
}

function renderPinnedTrail(track){
  var g=document.getElementById('pinned-trail');
  if(!g)return;
  if(!track||track.length<2){g.innerHTML='';return;}
  var pts=track.map(function(p){return p.x.toFixed(1)+','+p.y.toFixed(1);}).join(' ');
  var last=track[track.length-1];
  var col=last.alarm?'#f0883e':'#e3b341';
  g.innerHTML='<polyline points="'+pts+'" fill="none" stroke="'+col+'" stroke-width="1.5" stroke-dasharray="3,4" opacity=".7"/>'+
    '<circle cx="'+last.x.toFixed(1)+'" cy="'+last.y.toFixed(1)+'" r="4" fill="'+col+'" opacity=".6"/>';
}

function evTrack(ev){
  if(ev.track&&ev.track.length)return ev.track;
  var d=+(ev.dist||0),a=+(ev.ang||0);
  if(d>0&&d<=MAX_DIST&&!isNaN(d)&&!isNaN(a)){var p=targetSVG(d,a);return[{x:p.x,y:p.y,alarm:!!ev.alarm}];}
  return[];
}

function renderHistTrails(){
  var g=document.getElementById('hist-trails');
  if(!g)return;
  var h='';
  detLog.forEach(function(ev,i){
    var track=evTrack(ev);
    if(!track.length)return;
    var last=track[track.length-1];
    var stroke=ev.alarm?'rgba(139,69,19,0.25)':'rgba(42,90,128,0.25)';
    var dotFill=ev.alarm?'rgba(240,136,62,0.45)':'rgba(63,185,80,0.35)';
    if(track.length>=2){
      var pts=track.map(function(p){return p.x.toFixed(1)+','+p.y.toFixed(1);}).join(' ');
      h+='<polyline points="'+pts+'" fill="none" stroke="'+stroke+'" stroke-width="1" stroke-dasharray="2,4"/>';
    }
    h+='<circle cx="'+last.x.toFixed(1)+'" cy="'+last.y.toFixed(1)+'" r="4" fill="'+dotFill+'" stroke="'+
       (ev.alarm?'rgba(240,136,62,0.6)':'rgba(63,185,80,0.5)')+'" stroke-width=".8" data-i="'+i+'"/>';
  });
  g.innerHTML=h;
}

document.getElementById('scope').addEventListener('click',function(e){
  var pt=this.createSVGPoint();
  pt.x=e.clientX;pt.y=e.clientY;
  var svgP=pt.matrixTransform(this.getScreenCTM().inverse());
  var mx=svgP.x,my=svgP.y;
  var bestIdx=-1,bestDd=Infinity;
  detLog.forEach(function(ev,i){
    evTrack(ev).forEach(function(p){
      var dx=p.x-mx,dy=p.y-my,dd=dx*dx+dy*dy;
      if(dd<bestDd){bestDd=dd;bestIdx=i;}
    });
  });
  if(bestIdx>=0&&bestDd<=900){
    selectDetRow(bestIdx);
    var row=document.querySelector('.lr[data-i="'+bestIdx+'"]');
    if(row)row.scrollIntoView({block:'nearest'});
  }else{
    pinnedTrack=null;renderPinnedTrail(null);
    document.querySelectorAll('.lr-sel').forEach(function(r){r.classList.remove('lr-sel');});
  }
});

function renderCandidates(cs){
  var el=document.getElementById('candidates');
  var ccEl=document.getElementById('ccount');
  var nmov=0;for(var i=0;i<cs.length;i++)if(cs[i].mov)nmov++;
  ccEl.textContent=cs.length?(cs.length+' dev'+(nmov?' \u00b7 '+nmov+' mov':'')):'';
  ccEl.className=cs.length?'sh-r live':'sh-r';
  el.innerHTML='';
  if(!cs.length){
    el.innerHTML='<div style="font-size:10px;color:#8b949e;padding:4px 10px">Awaiting radar trigger</div>';
    return;}
  cs.forEach(function(c){
    var pct=Math.round(c.score*100);
    var dotColor=pct>70?'#f0883e':pct>40?'#e3b341':'#21262d';
    var chLabel=c.wifi?'WiFi'+(c.ch?'\u00b7'+c.ch:''):'BLE';
    var mac=privacyMode?'XX:XX':c.mac;
    var nm=privacyMode?'REDACTED':(c.name||'');
    var mf=privacyMode?'':(c.manuf||'');
    var tid=c.tid>0?'<span class="ctid">\u21ba</span>':'';
    var dir=c.mov?(c.dir>0?'<span class="sdir app" title="approaching">\u2191</span>':
                   c.dir<0?'<span class="sdir rec" title="receding">\u2193</span>':
                           '<span class="sdir" title="moving">\u2022</span>'):
                  '<span class="sdir"></span>';
    var bars=Math.max(0,Math.min(4,Math.round((c.rssi+100)/70*4)));
    var bh='';for(var b=0;b<4;b++)bh+='<i class="'+(b<bars?'on':'')+'"></i>';
    var row=document.createElement('div');
    row.className='sr'+(c.mov?' mov':'');
    row.innerHTML='<div class="si" style="background:'+dotColor+'"></div>'+
      dir+tid+
      '<span class="sp2'+(pct>40?' hi':'')+'">'+pct+'%</span>'+
      '<span class="st '+(c.wifi?'wifi':'ble')+'">'+chLabel+'</span>'+
      '<span class="sm2">'+mac+'</span>'+
      (nm?'<span class="sn2">'+nm+'</span>':'')+
      (mf?'<span class="smf">'+mf+'</span>':'')+
      '<span class="sbars">'+bh+'</span>'+
      '<span class="ss2">'+c.rssi+'</span>';
    el.appendChild(row);
  });
}

function wsSMsg(e){
  scanBusy=false;setScanBtn('idle');
  var ev=JSON.parse(e.data);
  ev.track=lastDetectionTrack.slice();
  lastCandidates=ev.candidates||[];
  renderCandidates(lastCandidates);
  if(lastClearTime!==null&&performance.now()-lastClearTime<3000)return;
  detLog.unshift(ev);
  if(detLog.length>50)detLog.pop();
  renderDetLog();
  renderGraphs();
}

function fmtUptime(t_ms){
  var s=Math.floor(t_ms/1000),m=Math.floor(s/60)%60,h=Math.floor(s/3600);
  var ss=String(s%60).padStart(2,'0'),mm=String(m).padStart(2,'0');
  return h?h+':'+mm+':'+ss:mm+':'+ss;
}

function renderDetLog(){
  var el=document.getElementById('det-log');
  document.getElementById('dlog-cnt').textContent=detLog.length;
  if(!detLog.length){el.innerHTML='';renderHistTrails();return;}
  var frags=[];
  detLog.forEach(function(ev,i){
    var t=fmtUptime(ev.t||ev.t_ms||0);
    var d=isFinite(ev.dist)&&ev.dist>0?ev.dist.toFixed(0)+'m':'--';
    var dir=ev.dir>0?'TOWARD':ev.dir<0?'AWAY':'--';
    var alm=ev.alarm?'<span class="la2">ALM</span>':'<span class="la2"></span>';
    var clsMap={1:'PERSON',2:'VEHICLE'};
    var cls=clsMap[ev.cls]||'';
    var cands=(ev.candidates||ev.c||[]);
    var nc=cands.length;
    var expCands=cands.map(function(c){
      var pct=Math.round((c.score||0)*100);
      var mac=privacyMode?'XX:XX':(c.mac||'');
      var nm=privacyMode?'REDACTED':(c.name||'');
      var ty=c.wifi?'W':'B';
      return '<div class="lexp-c"><span class="lexp-mac">'+mac+'</span>'+
        '<span class="lexp-score">'+pct+'%</span>'+
        '<span style="color:#adbac7">'+ty+'</span>'+
        '<span>'+c.rssi+'dBm</span>'+
        (nm?'<span class="lexp-name">'+nm+'</span>':'')+'</div>';
    }).join('');
    var expInner=nc?expCands:'<div class="lexp-empty">no candidates</div>';
    frags.push(
      '<div class="lr" data-i="'+i+'" data-t="'+(ev.t_ms||ev.t||0)+'" onclick="selectDetRow('+i+')">'+
        '<span class="lt">'+t+'</span>'+
        '<span class="ld">'+d+' '+dir+'</span>'+
        '<span class="lc">'+cls+'</span>'+
        alm+
        '<span class="lct">'+nc+'</span>'+
        '<span class="lr-chev">&#9658;</span>'+
      '</div>'+
      '<div class="lexp"><div class="lexp-inner">'+expInner+'</div></div>'
    );
  });
  el.innerHTML=frags.join('');
  renderHistTrails();
}

function clearDetLog(){
  if(!confirm('Clear session log and SD history?'))return;
  fetch('/api/detlog',{method:'DELETE'}).then(function(){
    lastClearTime=performance.now();
    detLog=[];pinnedTrack=null;lastDetectionTrack=[];trackPoints=[];
    lastDist=0;lastAng=0;
    renderDetLog();renderGraphs();
    renderPinnedTrail(null);
    renderLiveTrail();
    document.getElementById('tdot').style.display='none';
    document.getElementById('ghost').style.display='none';
    document.getElementById('callout').style.display='none';
    ['sd','scls','sang','sv','sdir','ssnr'].forEach(function(id){
      var el=document.getElementById(id);
      if(el){el.textContent='--';el.classList.remove('hi');}
    });
  });
}

function selectDetRow(i){
  var row=document.querySelector('.lr[data-i="'+i+'"]');
  if(!row)return;
  var wasSel=row.classList.contains('lr-sel');
  document.querySelectorAll('.lr').forEach(function(r){r.classList.remove('lr-sel');});
  row.classList.toggle('open');
  if(wasSel){
    pinnedTrack=null;
    renderPinnedTrail(null);
    if(performance.now()-lastWsTime>3000){document.getElementById('callout').style.display='none';}
    return;
  }
  row.classList.add('lr-sel');
  var ev=detLog[i];
  pinnedTrack=(ev&&ev.track&&ev.track.length)?ev.track:null;
  renderPinnedTrail(pinnedTrack);
  if(pinnedTrack&&pinnedTrack.length){
    var last=pinnedTrack[pinnedTrack.length-1];
    if(last.dist>0&&last.dist<=MAX_DIST){
      updateSVGTarget(last.dist,last.ang,last.alarm,last.cls||0,last.spd||0);
    }
  }
}
function highlightDetRow(ts){
  var idx=-1;
  detLog.forEach(function(ev,i){if((ev.t_ms||ev.t||0)===ts)idx=i;});
  if(idx<0)return;
  selectDetRow(idx);
  var row=document.querySelector('.lr[data-i="'+idx+'"]');
  if(row)row.scrollIntoView({block:'nearest'});
}

function switchTab(el,panelId){
  var tabs=document.getElementById('gtabs');
  tabs.querySelectorAll('.gtab').forEach(function(t){t.classList.remove('act')});
  el.classList.add('act');
  var sib=tabs.nextElementSibling;
  while(sib&&sib.classList.contains('gbody')){
    sib.style.display='none';
    sib=sib.nextElementSibling;
  }
  document.getElementById(panelId).style.display='';
}

function renderGraphs(){
  renderTimeline();
  renderDistanceChart();
  renderHeatmap();
}

function setChartEmpty(svgId,emptyId,show){
  var e=document.getElementById(emptyId);
  var s=document.getElementById(svgId);
  if(e)e.style.display=show?'block':'none';
  if(s)s.style.display=show?'none':'block';
}
function renderTimeline(){
  var svg=document.getElementById('chart-timeline');
  if(!detLog.length){setChartEmpty('chart-timeline','chart-timeline-empty',true);return;}
  setChartEmpty('chart-timeline','chart-timeline-empty',false);
  var now=detLog[0].t||detLog[0].t_ms||0;
  var buckets=new Array(12);
  for(var b=0;b<12;b++){buckets[b]={n:0,a:0};}
  detLog.forEach(function(ev){
    var t=ev.t||ev.t_ms||0;
    var hoursAgo=(now-t)/3600000;
    var idx=11-Math.min(11,Math.floor(hoursAgo));
    buckets[idx].n++;
    if(ev.alarm)buckets[idx].a++;
  });
  var maxN=1;
  buckets.forEach(function(b){if(b.n>maxN)maxN=b.n});
  var barW=15,gap=3,totalW=12*(barW+gap)-gap;
  var offX=(220-totalW)/2;
  var h='';
  buckets.forEach(function(b,i){
    var x=offX+i*(barW+gap);
    var bh=b.n?(b.n/maxN)*40:0;
    var col=b.a>0?'#8b4513':'#2d5a2d';
    if(b.n===0)col='#1e262e';
    h+='<rect x="'+x+'" y="'+(44-bh)+'" width="'+barW+'" height="'+Math.max(bh,1)+'" fill="'+col+'"/>';
  });
  svg.innerHTML='<line x1="0" y1="22" x2="220" y2="22" stroke="#1a2030" stroke-width=".5"/>'+h;
}

function renderDistanceChart(){
  var svg=document.getElementById('chart-distance');
  var recent=detLog.slice(0,20).reverse();
  if(recent.length<2){setChartEmpty('chart-distance','chart-distance-empty',true);return;}
  setChartEmpty('chart-distance','chart-distance-empty',false);
  var pts=[];
  recent.forEach(function(ev,i){
    var d=isFinite(ev.dist)?ev.dist:0;
    var x=(i/(recent.length-1))*220;
    var y=44-((d/100)*44);
    pts.push(x.toFixed(1)+','+y.toFixed(1));
  });
  var h='<line x1="0" y1="22" x2="220" y2="22" stroke="#21262d" stroke-width=".5" stroke-dasharray="3,4"/>';
  h+='<polyline points="'+pts.join(' ')+'" fill="none" stroke="#2a5a8a" stroke-width="1.5" stroke-linejoin="round"/>';
  recent.forEach(function(ev,i){
    if(ev.alarm){
      var d=isFinite(ev.dist)?ev.dist:0;
      var x=(i/(recent.length-1))*220;
      var y=44-((d/100)*44);
      h+='<circle cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="2.5" fill="#8b4513"/>';
    }
  });
  svg.innerHTML=h;
}

function renderHeatmap(){
  var svg=document.getElementById('chart-heatmap');
  if(detLog.length<3){setChartEmpty('chart-heatmap','chart-heatmap-empty',true);return;}
  setChartEmpty('chart-heatmap','chart-heatmap-empty',false);
  var rows=5,cols=7,gx=2,gy=2;
  var cw=(220-(cols-1)*gx)/cols,ch=(34-(rows-1)*gy)/rows;
  var grid=[];
  for(var r=0;r<rows;r++){grid[r]=[];for(var c=0;c<cols;c++)grid[r][c]={n:0,a:0};}
  var now=detLog[0].t||detLog[0].t_ms||0;
  var span=rows*cols;
  detLog.forEach(function(ev){
    var t=ev.t||ev.t_ms||0;
    var hoursAgo=(now-t)/3600000;
    var slot=Math.min(span-1,Math.floor(hoursAgo));
    var row=Math.floor(slot/cols);
    var col=cols-1-(slot%cols);
    if(row<rows){grid[row][col].n++;if(ev.alarm)grid[row][col].a++;}
  });
  var h='';
  for(var r=0;r<rows;r++){
    for(var c=0;c<cols;c++){
      var x=c*(cw+gx);
      var y=r*(ch+gy);
      var g=grid[r][c];
      var fill='#1a2030';
      if(g.n>0)fill=g.a>0?(g.a>1?'#b55a1a':'#8b4513'):(g.n>2?'#2d7a2d':'#235a23');
      h+='<rect x="'+x+'" y="'+y+'" width="'+cw+'" height="'+ch+'" fill="'+fill+'"/>';
    }
  }
  svg.innerHTML=h;
}

function setGauge(barEl,pctEl,ratio){
  if(ratio==null||isNaN(ratio)){barEl.style.width='0%';pctEl.textContent='--';pctEl.className='tr-val';return;}
  var pct=Math.round(ratio*100);
  barEl.style.width=Math.min(ratio,1)*100+'%';
  pctEl.textContent=pct+'%';
  pctEl.className='tr-val hi';
}
function updateTraffic(d){
  var st=d.state||'idle';
  var stEl=document.getElementById('traf-state');
  var btn=document.getElementById('bl-btn');
  var prog=document.getElementById('bl-progress');
  var dpmEl=document.getElementById('traf-dpm');
  var devnEl=document.getElementById('traf-devn');
  if(st==='learning'){
    stEl.textContent='LEARNING';stEl.style.color='#e3b341';
    document.getElementById('bl-elapsed').textContent=d.elapsed||0;
    document.getElementById('bl-total').textContent=d.duration||0;
    prog.style.display='block';btn.textContent='Stop';blLearning=true;
    dpmEl.textContent='--';devnEl.textContent='--';
  } else if(st==='established'){
    stEl.textContent='ESTABLISHED';stEl.style.color='#3fb950';
    prog.style.display='none';btn.textContent='Restart';blLearning=false;
    dpmEl.textContent=d.detPerMin!=null?d.detPerMin.toFixed(1):'--';
    dpmEl.className='tsi-v hi';
    var devNow=d.avgDevices!=null&&d.devRatio!=null?Math.round(d.avgDevices*d.devRatio):'--';
    devnEl.textContent=devNow;
    devnEl.className='tsi-v hi';
  } else {
    stEl.textContent='NO BASELINE';stEl.style.color='#484f58';
    prog.style.display='none';btn.textContent='Start Baseline';blLearning=false;
    dpmEl.textContent='--';dpmEl.className='tsi-v';
    devnEl.textContent='--';devnEl.className='tsi-v';
  }
  var blb=document.getElementById('bl-badge');
  if(blb){if(st==='learning'){blb.style.display='';blb.textContent='● BASELINE '+(d.elapsed||0)+'/'+(d.duration||0)+'s';}else{blb.style.display='none';}}
  var sb=document.getElementById('scanBtn');
  if(sb){if(st==='learning'){sb.disabled=true;sb.textContent='BASELINE';}else if(!scanBusy){sb.disabled=false;sb.textContent='SCAN';}}
  setGauge(document.getElementById('traf-phys'),document.getElementById('traf-phys-pct'),
           st==='established'?d.physRatio:null);
  setGauge(document.getElementById('traf-dev'),document.getElementById('traf-dev-pct'),
           st==='established'?d.devRatio:null);
}
function pollBaseline(){fetch('/api/baseline').then(function(r){return r.json()}).then(updateTraffic).catch(function(){});}
setInterval(pollBaseline,2000);
pollBaseline();
function renderMesh(d){
  var peers=(d&&d.peers)||[];
  peers.sort(function(a,b){return (b.alive?1:0)-(a.alive?1:0)||String(a.id).localeCompare(String(b.id));});
  var el=document.getElementById('mesh-list');var cnt=document.getElementById('mesh-cnt');
  if(!el)return;
  var up=0;peers.forEach(function(p){if(p.alive)up++;});
  if(cnt)cnt.textContent=peers.length?(up+'/'+peers.length+' up'):'none';
  if(!peers.length){el.innerHTML='<div class="dr"><span class="dc" style="color:#484f58">no nodes seen</span></div>';return;}
  el.innerHTML=peers.map(function(p){
    var col=p.alive?'#3fb950':'#484f58';
    var ms=p.age_ms||0;var age=ms<60000?Math.round(ms/1000)+'s':Math.round(ms/60000)+'m';
    var ty=p.type||'?';
    var tcol=ty==='RADAR'?'#e3b341':(ty==='DIGI'?'#58a6ff':'#8b949e');
    var stats=(p.radar||'?')+' '+(p.dets||0)+'d/'+(p.alms||0)+'a'+(p.temp?' '+p.temp+'C':'')+(p.gps?' '+p.gps:'');
    return '<div class="dr"><div class="dd" style="background:'+col+'"></div>'+
      '<span class="dc">'+p.id+'</span>'+
      '<span class="state-pill" style="color:'+tcol+';border-color:'+tcol+'">'+ty+'</span>'+
      '<span class="da">'+stats+' · '+age+'</span></div>';
  }).join('');
}
function pollMesh(){fetch('/api/mesh').then(function(r){return r.json()}).then(renderMesh).catch(function(e){if(console.debug)console.debug('mesh poll fail',e);});}
setInterval(pollMesh,5000);pollMesh();
var meshBtn=document.getElementById('meshStatusBtn');
if(meshBtn)meshBtn.onclick=function(){var b=this;b.disabled=true;b.textContent='Pinging…';
  fetch('/api/mesh/status-all',{method:'POST'}).catch(function(e){if(console.debug)console.debug('status-all fail',e);}).finally(function(){
    setTimeout(function(){pollMesh();b.disabled=false;b.textContent='Ping Nodes';},2500);});};
function toggleBaseline(){
  if(blLearning){
    fetch('/api/baseline/stop',{method:'POST'}).then(pollBaseline);
  } else {
    var dur=parseInt(document.getElementById('bl-dur').value)||5;
    fetch('/api/baseline/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({duration:dur})}).then(pollBaseline);
  }
}

updatePrivacyBtn();

(function(){
  var handle=document.getElementById('rh');
  var lcol=document.getElementById('lcol');
  var dragging=false,startX,startW;
  handle.addEventListener('mousedown',function(e){
    dragging=true;startX=e.clientX;startW=lcol.offsetWidth;
    document.body.style.cursor='col-resize';document.body.style.userSelect='none';
    e.preventDefault();
  });
  document.addEventListener('mousemove',function(e){
    if(!dragging)return;
    var maxW=window.innerWidth*0.5;
    var w=Math.max(160,Math.min(maxW,startW+(e.clientX-startX)));
    lcol.style.width=w+'px';
  });
  document.addEventListener('mouseup',function(){
    if(!dragging)return;
    dragging=false;document.body.style.cursor='';document.body.style.userSelect='';
  });
  handle.addEventListener('touchstart',function(e){
    dragging=true;startX=e.touches[0].clientX;startW=lcol.offsetWidth;
    e.preventDefault();
  });
  document.addEventListener('touchmove',function(e){
    if(!dragging)return;
    var maxW=window.innerWidth*0.5;
    var w=Math.max(160,Math.min(maxW,startW+(e.touches[0].clientX-startX)));
    lcol.style.width=w+'px';
  });
  document.addEventListener('touchend',function(){
    if(!dragging)return;
    dragging=false;
  });
})();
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
        broadcastRadarSamples(s, &s, 1);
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
// Mesh outbound queue state (definitions used by initializeMesh + meshEnqueue +
// meshDrainTask below).
static const size_t MESH_QUEUE_MAX = 64;
static std::deque<String>  meshTxQueue;
static SemaphoreHandle_t   meshQueueMutex = nullptr;

void initializeMesh() {
    MESH_SERIAL.end();
    delay(100);
    MESH_SERIAL.setRxBufferSize(2048);
    MESH_SERIAL.setTxBufferSize(4096);
    MESH_SERIAL.begin(115200, SERIAL_8N1, MESH_RX_PIN, MESH_TX_PIN);
    gpio_set_pull_mode((gpio_num_t)MESH_RX_PIN, GPIO_PULLUP_ONLY);
    MESH_SERIAL.setTimeout(100);
    delay(100);
    while (MESH_SERIAL.available()) MESH_SERIAL.read();
    delay(300);
    serial1Mutex   = xSemaphoreCreateMutex();
    meshQueueMutex = xSemaphoreCreateMutex();
    Serial.printf("[MESH] UART0 on RX:%d TX:%d\n", MESH_RX_PIN, MESH_TX_PIN);
}

// Outbound mesh queue. Replaces the prior token-bucket drop policy: deferrable
// messages (CANDs, SCAN done, STATUS replies) are queued and flushed by
// meshDrainTask every 2s; non-deferrable messages (DET, alarms) write through
// immediately. Queue caps at MESH_QUEUE_MAX entries; on overflow the oldest line
// is evicted with a logged warning instead of dropping the newest.
static bool meshWriteLine(const String &msg) {
    if (serial1Mutex == nullptr) return false;
    const size_t msgLen = msg.length() + 2;
    if (xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(100)) != pdTRUE) {
        Serial.printf("[MESH] TX drop: mutex timeout: %.48s\n", msg.c_str());
        return false;
    }
    if (MESH_SERIAL.availableForWrite() < (int)msgLen) {
        int freeB = MESH_SERIAL.availableForWrite();
        xSemaphoreGive(serial1Mutex);
        Serial.printf("[MESH] TX wait: uart buf full (%d free, need %u): %.48s\n",
                      freeB, (unsigned)msgLen, msg.c_str());
        return false;
    }
    MESH_SERIAL.println(msg);
    MESH_SERIAL.flush();
    xSemaphoreGive(serial1Mutex);
    Serial.printf("[MESH TX] %s\n", msg.c_str());
    return true;
}

static void meshEnqueue(const String &msg) {
    if (meshQueueMutex == nullptr) {
        meshWriteLine(msg);
        return;
    }
    if (xSemaphoreTake(meshQueueMutex, pdMS_TO_TICKS(50)) != pdTRUE) {
        Serial.printf("[MESH] queue mutex timeout, direct-send: %.48s\n", msg.c_str());
        meshWriteLine(msg);
        return;
    }
    if (meshTxQueue.size() >= MESH_QUEUE_MAX) {
        Serial.printf("[MESH] queue full (%u), evict oldest: %.48s\n",
                      (unsigned)meshTxQueue.size(), meshTxQueue.front().c_str());
        meshTxQueue.pop_front();
    }
    meshTxQueue.push_back(msg);
    xSemaphoreGive(meshQueueMutex);
}

void sendToMeshSerial(const String &msg, bool canDelay) {
    if (canDelay) { meshEnqueue(msg); return; }
    meshWriteLine(msg);
}

void meshDrainTask(void *param) {
    uint32_t lastStatusPoll = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(2000));

        uint32_t now = millis();
        if (lastStatusPoll == 0 || (now - lastStatusPoll) >= MESH_STATUS_POLL_MS) {
            lastStatusPoll = now;
            meshEnqueue("@ALL STATUS");
        }
        if (meshPeersMutex && xSemaphoreTake(meshPeersMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            prunePeersLocked();
            xSemaphoreGive(meshPeersMutex);
        }

        if (meshQueueMutex == nullptr) continue;
        for (;;) {
            String next;
            if (xSemaphoreTake(meshQueueMutex, pdMS_TO_TICKS(100)) != pdTRUE) break;
            if (meshTxQueue.empty()) { xSemaphoreGive(meshQueueMutex); break; }
            next = meshTxQueue.front();
            meshTxQueue.pop_front();
            xSemaphoreGive(meshQueueMutex);

            if (!meshWriteLine(next)) {
                if (xSemaphoreTake(meshQueueMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
                    meshTxQueue.push_front(next);
                    xSemaphoreGive(meshQueueMutex);
                }
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(5));
        }
    }
}

void sendRadarDetect(const RadarSample &s) {
    const char *cls = (s.targetClass == TargetClass::VEHICLE) ? "VEHICLE" :
                      (s.targetClass == TargetClass::PERSON)  ? "PERSON"  : "UNKNOWN";
    char buf[96];
    snprintf(buf, sizeof(buf), "%s DET %.0fm %.0fkm/h %.0f\xC2\xB0 %s %s%s",
        getNodeId().c_str(),
        isnan(s.distance_m) ? 0.0f : s.distance_m,
        isnan(s.speed_mps)  ? 0.0f : s.speed_mps * 3.6f,
        isnan(s.angle_deg)  ? 0.0f : s.angle_deg,
        s.direction > 0 ? "twd" : "awy",
        cls,
        s.alarm ? " ALM" : "");
    sendToMeshSerial(String(buf), false);
}

void sendRadarScanResult(const DetectionEvent &ev, uint32_t triggerT) {
    static const int MAX_CAND = 4;
    const std::vector<ScanCandidate> &cand = ev.candidates;
    int firstWifi = -1, firstBle = -1;
    for (int i = 0; i < (int)cand.size(); i++) {
        if (cand[i].isWifi) { if (firstWifi < 0) firstWifi = i; }
        else                { if (firstBle  < 0) firstBle  = i; }
    }
    int order[MAX_CAND]; int n = 0;
    auto addIdx = [&](int idx) {
        if (idx < 0 || n >= MAX_CAND) return;
        for (int k = 0; k < n; k++) if (order[k] == idx) return;
        order[n++] = idx;
    };
    // Movers first (any type that passes the R² motion gate), then fill by score order —
    // with BLE proximity prior + R² gate, sort-by-score puts close BLE above static WiFi naturally.
    for (int i = 0; i < (int)cand.size(); i++) if (cand[i].isMoving) addIdx(i);
    (void)firstBle; (void)firstWifi;
    for (int i = 0; i < (int)cand.size() && n < MAX_CAND; i++) addIdx(i);

    int wifiN = ev.wifiTotal, bleN = ev.bleTotal, movN = ev.movingTotal;

    for (int j = 0; j < n; j++) {
        const ScanCandidate &c = cand[order[j]];
        char buf[160];
        const String &tag = c.name.length() ? c.name : c.manuf;
        const bool quoted = c.name.length() > 0;
        snprintf(buf, sizeof(buf), "%s CAND%d %s %ddBm %s%s%s%s%s%s",
            getNodeId().c_str(), j + 1,
            c.mac.c_str(), c.rssi,
            c.isWifi ? "WiFi" : "BLE",
            tag.length() ? " " : "", quoted ? "\"" : "", tag.c_str(), quoted ? "\"" : "",
            c.isMoving ? " mov" : "");
        sendToMeshSerial(String(buf), true);
    }
    char done[96];
    snprintf(done, sizeof(done), "%s SCAN done: %d WiFi %d BLE %d moving",
        getNodeId().c_str(), wifiN, bleN, movN);
    sendToMeshSerial(String(done), false);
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
static bool looksLikeNodeId(const String &s) {
    if (s.length() < 3 || s.length() > 8) return false;
    if (!isalpha((int)s[0]) || !isalpha((int)s[1])) return false;
    for (unsigned i = 2; i < s.length(); i++) if (!isdigit((int)s[i])) return false;
    return true;
}

// Register a peer by id (called for every node id seen in a relay chain)
static void registerPeer(const String &nid) {
    if (nid == getNodeId()) return;
    if (!meshPeersMutex || xSemaphoreTake(meshPeersMutex, pdMS_TO_TICKS(20)) != pdTRUE) return;
    MeshPeer &peer = meshPeers[nid];
    if (peer.nodeId.length() == 0) peer.nodeId = nid;
    peer.lastHeartbeat = millis();
    prunePeersLocked();
    xSemaphoreGive(meshPeersMutex);
}

// Locate first "<NODEID>: " prefix in msg, skipping leading radio name or
// any other garbage. NODEID = looksLikeNodeId pattern (2 alpha + digits).
// On match: senderId = nid uppercased (canonical), returns index of CMD
// content (just past ": "). On no match: returns -1.
static int findNodeIdPrefix(const String &msg, String &senderId) {
    int from = 0;
    while (true) {
        int colonSp = msg.indexOf(": ", from);
        if (colonSp < 0) return -1;
        int idStart = colonSp;
        while (idStart > 0 && (isalnum((int)msg[idStart - 1]) || msg[idStart - 1] == '_'))
            idStart--;
        String nid = msg.substring(idStart, colonSp);
        if (looksLikeNodeId(nid)) {
            senderId = nid;
            senderId.toUpperCase();
            return colonSp + 2;
        }
        from = colonSp + 1;
    }
}

void processMeshMessage(const String &msg) {
    if (msg.length() == 0 || msg.length() > 240) return;

    String cleanMessage = "";
    for (size_t i = 0; i < msg.length(); i++) {
        char c = msg[i];
        if (c >= 32 && c <= 126) cleanMessage += c;
    }
    if (cleanMessage.length() == 0) return;

    String senderId = "";
    String cmd;
    if (cleanMessage.startsWith("@")) {
        int sp = cleanMessage.indexOf(' ');
        if (sp < 2) return;
        String targetId = cleanMessage.substring(1, sp);
        if (targetId != "ALL" && targetId != getNodeId()) return;
        cmd = cleanMessage.substring(sp + 1);
    } else {
        int colonIdx = cleanMessage.indexOf(": ");
        if (colonIdx < 0 || colonIdx > 12) return;
        senderId = cleanMessage.substring(0, colonIdx);
        if (senderId == getNodeId()) return;
        cmd = cleanMessage.substring(colonIdx + 2);
        String innerId;
        int innerStart = findNodeIdPrefix(cmd, innerId);
        if (innerStart >= 0 && innerStart < 12 && innerId != getNodeId()) {
            senderId = innerId;
            cmd = cmd.substring(innerStart);
        }
        if (cmd.startsWith("@")) {
            int sp = cmd.indexOf(' ');
            if (sp < 2) return;
            String targetId = cmd.substring(1, sp);
            if (targetId != "ALL" && targetId != getNodeId()) return;
            cmd = cmd.substring(sp + 1);
        }
    }

    Serial.printf("[MESH] Processing message: '%s'\n", cleanMessage.c_str());

    if (looksLikeNodeId(senderId)) registerPeer(senderId);

    if (cmd.startsWith("TIME_SYNC_REQ:")) {
        time_t myTime = getClockEpoch();
        String resp = getNodeId() + ": TIME_SYNC_RESP:"
                    + String((unsigned long)myTime) + ":0:"
                    + String(micros()) + ":0";
        sendToMeshSerial(resp, false);
    } else if (cmd.startsWith("STATUS:")) {
        if (meshPeersMutex && xSemaphoreTake(meshPeersMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
            
          MeshPeer &peer = meshPeers[senderId];
            peer.nodeId = senderId;
            peer.lastHeartbeat = millis();

            auto getField = [&](const char *key) -> String {
                int idx = cmd.indexOf(key);
                if (idx < 0) return "";
                int start = idx + strlen(key);
                int end = cmd.indexOf(' ', start);
                if (end < 0) end = cmd.length();
                return cmd.substring(start, end);
            };

            String radar = getField("RADAR:");
            peer.radarState = radar.length() ? radar : getField("Mode:");

            String type = getField("TYPE:");
            peer.nodeType = type.length() ? type : (radar.length() ? "RADAR" : "DIGI");

            String gps = getField("GPS:");
            if (gps == "LOCKED" || gps == "LOST") {
                peer.gpsState = gps;
            } else if (gps.length() > 0) {
                peer.gpsState = "LOCKED";
            } else {
                peer.gpsState = "";
            }

            String scan = getField("Scan:");
            peer.scanState  = (cmd.indexOf("SCAN:Y") >= 0 || scan == "ACTIVE") ? "Y" : "N";
            String t = getField("Temp:"); t.replace("C", "");
            peer.temperature = t.toFloat();

            String up = getField("Up:");
            if (up.indexOf(':') >= 0) {
                int h = 0, m = 0, s = 0;
                sscanf(up.c_str(), "%d:%d:%d", &h, &m, &s);
                peer.uptime = h * 3600 + m * 60 + s;
            } else {
                peer.uptime = up.toInt();
            }

            String dets = getField("DETS:");
            if (!dets.length()) dets = getField("Hits:");
            peer.detections = dets.toInt();
            peer.alarms     = getField("ALMS:").toInt();
            xSemaphoreGive(meshPeersMutex);
        }
    } else if (cmd.startsWith("BASELINE:START")) {
        // BASELINE:START or BASELINE:START:300 (seconds)
        uint32_t dur = 300;
        int colon = cmd.lastIndexOf(':');
        if (colon >= 14) dur = (uint32_t)cmd.substring(colon + 1).toInt();
        if (dur < 60) dur = 60;
        baselineStart(dur);
        String resp = getNodeId() + ": BASELINE:ACK:START:" + String(dur);
        sendToMeshSerial(resp, false);
    } else if (cmd == "BASELINE:STOP") {
        baselineStop();
        sendToMeshSerial(getNodeId() + ": BASELINE:ACK:STOP", false);
    } else if (cmd == "BASELINE:STATUS") {
        String resp = getNodeId() + ": BASELINE:STATUS:" + baselineStatusJson();
        sendToMeshSerial(resp, false);

    } else if (cmd == "STATUS") {
        const char *radarSt = (radarState == RadarState::TRIGGERED) ? "TRIGGERED" :
                              (radarState == RadarState::LINGER)    ? "LINGER"    : "IDLE";
        uint32_t dets = 0, alms = 0;
        if (xSemaphoreTake(radarStatsMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            dets = radarStats.totalDetections;
            alms = radarStats.alarmCount;
            xSemaphoreGive(radarStatsMutex);
        }
        char buf[200];
        snprintf(buf, sizeof(buf),
            "%s: STATUS: TYPE:RADAR RADAR:%s SCAN:%s GPS:%s Temp:%.0fC Up:%lu DETS:%lu ALMS:%lu",
            getNodeId().c_str(),
            radarSt,
            (radarState != RadarState::IDLE) ? "Y" : "N",
            gpsValid ? "LOCKED" : "LOST",
            temperatureRead(),
            (unsigned long)(millis() / 1000),
            (unsigned long)dets,
            (unsigned long)alms);
        sendToMeshSerial(String(buf), false);

    } else if (cmd.startsWith("RADAR_CONFIG:")) {
        String params = cmd.substring(13);
        float   newDist = alarmDistM;
        float   newSpd  = alarmSpeedMps;
        float   newAng  = alarmAngleDeg;
        uint8_t newCls  = filterTargetClass;

        auto parseF = [&](const char *key, float &out) {
            String k = String(key) + "=";
            int idx = params.indexOf(k);
            if (idx >= 0) out = params.substring(idx + k.length()).toFloat();
        };
        auto parseU8 = [&](const char *key, uint8_t &out) {
            String k = String(key) + "=";
            int idx = params.indexOf(k);
            if (idx >= 0) out = (uint8_t)params.substring(idx + k.length()).toInt();
        };
        parseF("DIST", newDist);
        parseF("SPD",  newSpd);
        parseF("ANG",  newAng);
        parseU8("CLS", newCls);

        if (newDist <= 0 || newDist > 200 ||
            newSpd  <= 0 || newSpd  > 50  ||
            newAng  <= 0 || newAng  > 90  ||
            newCls  > 2) {
            sendToMeshSerial(getNodeId() + ": RADAR_CONFIG_ACK:ERR Invalid params", false);
        } else {
            alarmDistM        = newDist;
            alarmSpeedMps     = newSpd;
            alarmAngleDeg     = newAng;
            filterTargetClass = newCls;
            extern Preferences prefs;
            prefs.putFloat("rAlarmDist", newDist);
            prefs.putFloat("rAlarmSpd",  newSpd);
            prefs.putFloat("rAlarmAng",  newAng);
            prefs.putUChar("rFilterCls", newCls);
            char ack[120];
            snprintf(ack, sizeof(ack),
                "%s: RADAR_CONFIG_ACK:OK DIST=%.1f SPD=%.1f ANG=%.1f CLS=%u",
                getNodeId().c_str(), newDist, newSpd, newAng, newCls);
            sendToMeshSerial(String(ack), false);
        }

    } else if (cmd.startsWith("SCAN_START:")) {
        sendToMeshSerial(getNodeId() + ": SCAN_ACK:STARTED", false);
        xSemaphoreGive(scanTriggerSemaphore);

    } else if (cmd == "STOP") {
        xSemaphoreTake(scanStopSemaphore, 0);
        xSemaphoreGive(scanStopSemaphore);
        sendToMeshSerial(getNodeId() + ": STOP_ACK:OK", false);

    } else {
        Serial.printf("[MESH RX] %s: %s\n", senderId.c_str(), cmd.c_str());
        broadcastToLog("[MESH RX] " + senderId + ": " + cmd);
    }

    
}

// ── uartForwardTask ────────────────────────────────────────────────────────────
void uartForwardTask(void *parameter) {
  static String meshBuffer = "";

  for (;;) {
    String rxChunk = "";
    uint32_t lastRxMicros = 0;
    if (serial1Mutex != nullptr && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
      while (MESH_SERIAL.available()) {
        rxChunk += (char)MESH_SERIAL.read();
        lastRxMicros = micros();
      }
      xSemaphoreGive(serial1Mutex);
    }

    for (size_t i = 0; i < rxChunk.length(); i++) {
      char c = rxChunk[i];
      if ((c < 32 || c > 126) && c != '\n' && c != '\r') continue;

      if (c == '\n' || c == '\r') {
        if (meshBuffer.length() > 0) {
          Serial.printf("[MESH RX] %s\n", meshBuffer.c_str());
          processMeshMessage(meshBuffer);
          meshBuffer = "";
        }
      } else {
        meshBuffer += c;
        if (meshBuffer.length() > 1024) {
          meshBuffer = "";
        }
      }
    }
    vTaskDelay(pdMS_TO_TICKS(2));
  }
}

// ── Baseline HTTP handlers ─────────────────────────────────────────────────────
static void handleBaselineGet(AsyncWebServerRequest *req) {
    req->send(200, "application/json", baselineStatusJson());
}
static void handleBaselineStart(AsyncWebServerRequest *req, JsonVariant &json) {
    uint32_t dur = 300;
    if (json.is<JsonObject>()) {
        JsonObject obj = json.as<JsonObject>();
        if (obj.containsKey("duration")) dur = (uint32_t)(int)obj["duration"] * 60;
    }
    baselineStart(dur);
    req->send(200, "application/json", "{\"ok\":true}");
}
static void handleBaselineStop(AsyncWebServerRequest *req) {
    baselineStop();
    req->send(200, "application/json", "{\"ok\":true}");
}

// ── Mesh peer HTTP handler ─────────────────────────────────────────────────────
static void handleMesh(AsyncWebServerRequest *req) {
    DynamicJsonDocument doc(2048);
    JsonArray peers = doc.createNestedArray("peers");
    if (meshPeersMutex && xSemaphoreTake(meshPeersMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        uint32_t now = millis();
        for (auto &entry : meshPeers) {
            MeshPeer &peer = entry.second;
            uint32_t age = now - peer.lastHeartbeat;
            JsonObject p = peers.createNestedObject();
            p["id"]     = peer.nodeId;
            p["type"]   = peer.nodeType.length() ? peer.nodeType : "?";
            p["radar"]  = peer.radarState;
            p["scan"]   = peer.scanState;
            p["gps"]    = peer.gpsState;
            p["temp"]   = serialized(String(peer.temperature, 1));
            p["uptime"] = peer.uptime;
            p["dets"]   = peer.detections;
            p["alms"]   = peer.alarms;
            p["age_ms"] = (int)age;
            p["alive"]  = (age < 120000);
        }
        xSemaphoreGive(meshPeersMutex);
    }
    String json;
    serializeJson(doc, json);
    req->send(200, "application/json", json);
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────
static void handleRoot(AsyncWebServerRequest *req) {
    // beginResponse_P streams directly from flash in 1460-byte chunks; avoids
    // copying the 38KB HTML body into heap (which starves the rest of the system).
    AsyncWebServerResponse *resp = req->beginResponse(
        200, "text/html", (const uint8_t *)RADAR_UI_HTML, sizeof(RADAR_UI_HTML) - 1);
    req->send(resp);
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
    static const size_t LOG_CAP = 128;  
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
    if (ESP.getFreeHeap() < 24000) {
        req->send(503, "application/json", "{\"error\":\"low heap\"}");
        return;
    }

    uint16_t page  = 0;
    uint16_t limit = 40;
    if (req->hasParam("page"))  page  = (uint16_t)req->getParam("page")->value().toInt();
    if (req->hasParam("limit")) limit = (uint16_t)constrain(
        req->getParam("limit")->value().toInt(), 1, 60);

    String out;
    out.reserve(6144);
    out = "{\"page\":";
    out += page;
    out += ",\"limit\":";
    out += limit;
    out += ",\"data\":[";

    bool first = true;
    if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        const size_t total = detectionEvents.size();
        const size_t start = page * limit;

        for (size_t i = start; i < total && i < start + limit; i++) {
            const auto &ev = detectionEvents[i];
            if (!first) out += ',';
            first = false;

            StaticJsonDocument<1024> doc;
            JsonObject o = doc.to<JsonObject>();
            o["t"]     = ev.t_ms;
            o["dist"]  = ev.radarDistM;
            o["spd"]   = ev.radarSpeedMps;
            o["ang"]   = ev.radarAngleDeg;
            o["dir"]   = ev.radarDirection;
            o["alarm"] = ev.alarm;
            o["cls"]   = static_cast<uint8_t>(ev.targetClass);

            JsonArray ca = o.createNestedArray("c");
            uint8_t cCap = 0;
            for (const auto &c : ev.candidates) {
                if (cCap++ >= 6) break;
                JsonObject co = ca.createNestedObject();
                co["mac"]   = c.mac;
                co["name"]  = c.name;
                if (c.manuf.length()) co["manuf"] = c.manuf;
                co["score"] = c.score;
                co["rssi"]  = c.rssi;
                co["wi"]    = c.isWifi;
            }

            serializeJson(doc, out);
        }

        const size_t remaining = (total > start + limit) ? total - start - limit : 0;
        out += "],\"total\":";
        out += total;
        out += ",\"remaining\":";
        out += remaining;
        out += '}';

        xSemaphoreGive(detectionEventsMutex);
    } else {
        out = "{\"error\":\"mutex\"}";
    }

    req->send(200, "application/json", out);
}

static void handleDetLogDelete(AsyncWebServerRequest *req) {
    if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        detectionEvents.clear();
        xSemaphoreGive(detectionEventsMutex);
    }
    if (SafeSD::exists("/detlog.jsonl"))
        SafeSD::remove("/detlog.jsonl");
    req->send(200, "application/json", "{\"ok\":true}");
}

struct DetLogStream { fs::File f; bool done = false; };

static void handleDetLog(AsyncWebServerRequest *req) {
    if (!SafeSD::isAvailable()) {
        req->send(503, "text/plain", "SD not available");
        return;
    }
    if (!SafeSD::exists("/detlog.jsonl")) {
        req->send(404, "text/plain", "No historical log yet");
        return;
    }

    DetLogStream *ds = new DetLogStream{ fs::File(), false };
    {
        SDLock lk;
        if (!lk.ok()) {
            delete ds;
            req->send(503, "text/plain", "SD busy");
            return;
        }
        ds->f = SD.open("/detlog.jsonl", FILE_READ);
    }
    if (!ds->f) {
        delete ds;
        req->send(500, "text/plain", "Open failed");
        return;
    }

    req->onDisconnect([ds]() {
        SDLock lk(500);
        if (!ds->done) {
            if (ds->f) ds->f.close();
            ds->done = true;
        }
        delete ds;
    });

    AsyncWebServerResponse *resp = req->beginChunkedResponse(
        "application/x-ndjson",
        [ds](uint8_t *buf, size_t maxLen, size_t /*index*/) -> size_t {
            if (ds->done) return 0;
            SDLock lk(500);
            if (!lk.ok()) return RESPONSE_TRY_AGAIN;
            if (!ds->f || !ds->f.available()) {
                if (ds->f) ds->f.close();
                ds->done = true;
                return 0;
            }
            return ds->f.read(buf, maxLen);
        });
    req->send(resp);
}

// ── initializeNetwork ──────────────────────────────────────────────────────────
void initializeNetwork() {
    if (!meshPeersMutex) meshPeersMutex = xSemaphoreCreateMutex();
    Serial.println("[NET] Initializing mesh UART...");
    initializeMesh();

    Serial.println("[NET] Starting AP...");
    WiFi.mode(WIFI_AP_STA);  // STA required for scanNetworks
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    // C5 is DBSC dual-band — must explicitly enable 5G scan path or
    // scanNetworks() throws "unsupported channel ch_num:149" log spam
    // (which corrupts adjacent GPIO12 UART via brief power/EMI fluctuation).
    esp_wifi_set_country_code("US", true);              // US non-DFS 5G channels (36/40/44/48/149/153/157/161/165) allowed
    esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);        // 2.4G + 5G dual-band scan
#endif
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
    esp_wifi_set_ps(WIFI_PS_NONE);  // disable power save — prevents AP beacon gaps
    WiFi.setHostname("radarnode");
    if (MDNS.begin("radarnode")) MDNS.addService("http", "tcp", 80);
    Serial.printf("[NET] AP: %s  IP: %s  pass: %s\n",
                  ssid.c_str(), WiFi.softAPIP().toString().c_str(), pass.c_str());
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
    server.on("/api/events",       HTTP_GET,    handleEvents);
    server.on("/api/detlog.jsonl", HTTP_GET,    handleDetLog);
    server.on("/api/detlog",       HTTP_DELETE, handleDetLogDelete);
    server.on("/api/config",   HTTP_POST,
        [](AsyncWebServerRequest *r){}, nullptr, handleConfig);
    server.on("/api/restart", HTTP_POST, [](AsyncWebServerRequest *req) {
        req->send(200, "text/plain", "Rebooting");
        delay(100);
        ESP.restart();
    });
    server.on("/api/scan", HTTP_POST, [](AsyncWebServerRequest *req) {
        if (gTrafficBaseline.state == BaselineState::LEARNING) { req->send(409, "application/json", "{\"ok\":false,\"baseline\":true}"); return; }
        if (scanRunning.load()) { req->send(409, "application/json", "{\"ok\":false,\"busy\":true}"); return; }
        xSemaphoreGive(scanTriggerSemaphore);
        req->send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/mesh",           HTTP_GET,  handleMesh);
    server.on("/api/mesh/status-all", HTTP_POST, [](AsyncWebServerRequest *req) {
        sendToMeshSerial("@ALL STATUS", false);
        req->send(200, "application/json", "{\"ok\":true}");
    });
    server.on("/api/baseline",       HTTP_GET,  handleBaselineGet);
    server.on("/api/baseline/stop",  HTTP_POST, handleBaselineStop);
    server.addHandler(new AsyncCallbackJsonWebHandler("/api/baseline/start",
      [](AsyncWebServerRequest *req, JsonVariant &json) {
        handleBaselineStart(req, json);
    }));
    server.addHandler(new AsyncCallbackJsonWebHandler("/api/radar/config",
      [](AsyncWebServerRequest *req, JsonVariant &json) {
        handleRadarConfigPost(req, json);
    }));
    server.onNotFound([](AsyncWebServerRequest *req) {
        if (req->method() == HTTP_OPTIONS) {
            AsyncWebServerResponse *resp = req->beginResponse(204);
            resp->addHeader("Access-Control-Allow-Origin", "*");
            resp->addHeader("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
            resp->addHeader("Access-Control-Allow-Headers", "Content-Type");
            req->send(resp);
        } else {
            req->send(404);
        }
    });
    DefaultHeaders::Instance().addHeader("Access-Control-Allow-Origin", "*");
    server.begin();
    Serial.println("[NET] HTTP server started — http://192.168.4.1/");
}
