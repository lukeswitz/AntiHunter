// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "network.h"
#include "hardware.h"
#include <esp_wifi.h>
#include "radar.h"
#include "scanner.h"
#include "tri.h"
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
    double   lat           = 0.0;
    double   lon           = 0.0;
    bool     hasPos        = false;
};
static std::map<String, MeshPeer> meshPeers;
static SemaphoreHandle_t          meshPeersMutex = nullptr;

static const uint32_t MESH_PEER_TIMEOUT_MS = 900000;
static const size_t   MESH_PEER_MAX        = 64;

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
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<title>RadarNode</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--rowh:28px}
[data-theme="dark"]{--bg:#0d1117;--bg2:#080d12;--surf:#161b22;--bord:#21262d;--bord2:#30363d;--rowb:#1b2129;--txt:#e6edf3;--txt2:#c9d1d9;--mut:#9aa7b4;--acc:#58a6ff;--warn:#f0883e;--ok:#3fb950;--dang:#f85149;--vio:#bc8cff;--gold:#e3b341;--movbg:#1c1207;--hov:#11161d;--scope:#080d12;--wedge:#050d14;--grid:#35597d;--grid2:#29456a;--ghost:#3a5a6a;--cofill:#07111a;--costr:#1e4a70;--cotop:#2a5a80;--cotxt:#e0e0e0;--btnbd:#55606e;--btnbg:#222b36;--btnbgh:#2d3846;--goldbg:rgba(227,179,65,.12);--hm0:#1a2030;--hmlo:#235a23;--hmhi:#2d7a2d;--hmal:#8b4513;--hmal2:#b55a1a}
[data-theme="light"]{--bg:#f6f8fa;--bg2:#eceff3;--surf:#ffffff;--bord:#d0d7de;--bord2:#b8c0c9;--rowb:#e4e8ec;--txt:#0f1720;--txt2:#1f2933;--mut:#57616b;--acc:#0a5ecc;--warn:#b3560b;--ok:#1a7f37;--dang:#c22b23;--vio:#7a3fd0;--gold:#8a6100;--movbg:#fff4e6;--hov:#eef1f5;--scope:#e8edf2;--wedge:#dbe3ec;--grid:#7d9bb8;--grid2:#9db2c6;--ghost:#6f8a9c;--cofill:#ffffff;--costr:#5c86b0;--cotop:#3a6d9c;--cotxt:#0f1720;--btnbd:#9aa5b1;--btnbg:#ffffff;--btnbgh:#eef1f5;--goldbg:rgba(138,97,0,.10);--hm0:#dfe5ec;--hmlo:#9ed3a1;--hmhi:#3f8f43;--hmal:#e2ae82;--hmal2:#c05f1c}
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--txt2);font-family:-apple-system,"SF Pro Text","Segoe UI",sans-serif;height:100vh;height:100dvh;overflow:hidden}
body{display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:10px;padding:6px 14px;border-bottom:1px solid var(--bord);flex-shrink:0;min-height:42px;background:var(--bg)}
.logo{font-size:14px;font-weight:700;letter-spacing:.1em;color:var(--txt)}
.node-tag{font-size:12px;color:var(--mut);font-family:monospace}
.hsp{flex:1}
.alarm-dot{width:10px;height:10px;border-radius:50%;background:var(--bord);transition:all .2s;flex-shrink:0}
.alarm-dot.on{background:var(--warn);box-shadow:0 0 8px rgba(240,136,62,.7)}
.state-pill{font-size:10px;letter-spacing:.1em;border:1px solid;padding:2px 8px;border-radius:3px}
.s-idle{color:var(--mut);border-color:var(--bord2)}
.s-triggered{color:var(--gold);border-color:var(--gold)}
.s-linger{color:var(--acc);border-color:var(--acc)}
.s-baseline{color:var(--gold);border-color:var(--gold);background:var(--goldbg)}
.hbtn{padding:6px 14px;border-radius:5px;border:1px solid var(--btnbd);background:var(--btnbg);color:var(--txt);cursor:pointer;font-size:13px;font-weight:600;font-family:inherit;letter-spacing:.04em}
.hbtn:hover:not(:disabled){border-color:var(--acc);color:var(--acc);background:var(--btnbgh)}
.hbtn:disabled{opacity:.45;cursor:default}
.icbtn{width:30px;height:30px;padding:0;border:none;background:transparent;color:var(--mut);cursor:pointer;border-radius:6px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0}
.icbtn:hover{color:var(--txt);background:var(--surf)}
.icbtn svg{width:17px;height:17px;display:block}
main{flex:1;display:flex;overflow:hidden;min-height:0}
.lcol{width:280px;flex-shrink:0;display:flex;flex-direction:column;background:var(--bg);min-height:0}
.scope-wrap{flex:1;min-height:0;position:relative;background:var(--scope);overflow:hidden}
.scope-wrap svg{position:absolute;inset:0;width:100%;height:100%}
.ss{display:grid;grid-template-columns:1fr 1fr 1fr;gap:1px;background:var(--bord);flex-shrink:0}
.sc{background:var(--bg);padding:6px 10px}
.sc-l{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--mut);line-height:1.3}
.sc-v{font-size:22px;font-weight:400;color:var(--txt);line-height:1.2;white-space:nowrap;overflow:hidden;font-family:monospace}
.sc-v.hi{color:var(--txt);font-weight:600}
.sc-v.alm{color:var(--warn);font-weight:700;font-size:20px}
.sc-v.sm{font-size:18px}
.sc-v.dim{color:var(--mut)}
.rh{width:10px;flex-shrink:0;background:var(--bg);border-left:1px solid var(--bord);cursor:col-resize;position:relative;transition:background .15s}
.rh::after{content:'';position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);width:2px;height:28px;border-radius:1px;background:var(--bord2)}
.rh:hover,.rh.drag{background:var(--surf)}
.rh:hover::after,.rh.drag::after{background:var(--acc)}
.rcol{flex:1;display:flex;flex-direction:column;min-height:0;background:var(--bg)}
.rscroll{flex:1;min-height:0;overflow-y:auto}
.rscroll::-webkit-scrollbar{width:6px}
.rscroll::-webkit-scrollbar-thumb{background:var(--bord2);border-radius:3px}
.sh{display:flex;align-items:center;gap:8px;padding:0 12px;min-height:38px;background:var(--surf);border-top:1px solid var(--bord);border-bottom:1px solid var(--bord);flex-shrink:0}
.sh-l{font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--txt);flex:0 0 auto;white-space:nowrap}
.sh .hbtn{padding:4px 12px;font-size:12px}
.shsel{font-size:12px;font-family:inherit;color:var(--txt);background:var(--btnbg);border:1px solid var(--btnbd);border-radius:5px;padding:4px 7px;cursor:pointer;flex-shrink:0}
.shsel:disabled{opacity:.5;cursor:default}
.hbtn.prim{border-color:var(--acc);color:var(--acc);background:rgba(88,166,255,.12);font-weight:600}
.hbtn.prim:hover:not(:disabled){background:var(--acc);color:#fff}
.tgl{position:relative;display:inline-flex;flex-shrink:0;cursor:pointer}
.tgl input{position:absolute;opacity:0;width:0;height:0}
.tgl-t{width:38px;height:21px;border-radius:11px;background:var(--bord2);border:1px solid var(--bord2);transition:background .18s;display:block}
.tgl-t::after{content:'';position:absolute;top:3px;left:3px;width:15px;height:15px;border-radius:50%;background:var(--bg);transition:transform .18s}
.tgl input:checked+.tgl-t{background:var(--ok);border-color:var(--ok)}
.tgl input:checked+.tgl-t::after{transform:translateX(17px)}
.tgl input:focus-visible+.tgl-t{box-shadow:0 0 0 3px var(--accbg,rgba(88,166,255,.3))}
.sh-r{font-size:13px;color:var(--mut);margin-left:auto;flex-shrink:0}
.sh-r.live{color:var(--acc)}
.sr{display:flex;align-items:center;gap:6px;padding:0 12px;height:var(--rowh);border-bottom:1px solid var(--rowb);font-family:monospace;font-size:14px}
.si{width:8px;height:8px;border-radius:50%;flex-shrink:0}
.sp2{font-size:14px;min-width:42px;color:var(--mut);font-weight:400}
.sp2.hi{color:var(--txt);font-weight:600}
.st{font-size:12px;border:1px solid var(--bord2);color:var(--mut);padding:1px 5px;border-radius:3px;min-width:46px;text-align:center;line-height:1.6}
.sm2{font-size:14px;color:var(--txt2);flex:0 0 auto;white-space:nowrap}
.sn2{font-size:13px;color:var(--txt2);flex:0 1 auto;flex-shrink:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.smf{font-size:12px;color:var(--mut);border:1px solid var(--bord2);border-radius:3px;padding:1px 5px;flex:0 1 auto;flex-shrink:6;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ss2{font-size:13px;color:var(--mut);flex-shrink:0;min-width:38px;text-align:right}
.sr .ctid{font-size:12px;color:var(--warn);flex-shrink:0}
.sr.mov{background:var(--movbg);border-left:2px solid var(--warn);padding-left:10px}
.sr.mov .sm2{color:var(--warn);font-weight:600}
.sdir{font-size:14px;font-weight:700;flex-shrink:0;width:13px;text-align:center;line-height:1}
.sdir.app{color:var(--dang)}
.sdir.rec{color:var(--acc)}
.st.wifi{color:var(--acc);border-color:var(--acc)}
.st.ble{color:var(--vio);border-color:var(--vio)}
.sbars{display:inline-flex;align-items:flex-end;gap:1px;height:13px;flex-shrink:0;margin-left:auto}
.sbars i{width:3px;background:var(--bord2);display:inline-block}
.sbars i:nth-child(1){height:4px}
.sbars i:nth-child(2){height:7px}
.sbars i:nth-child(3){height:10px}
.sbars i:nth-child(4){height:13px}
.sbars i.on{background:var(--ok)}
.gtabs{display:flex;background:var(--bg2);border-bottom:1px solid var(--bord);height:38px}
.gtab{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;font-size:12px;color:var(--mut);letter-spacing:.06em;text-transform:uppercase;cursor:pointer;border-bottom:2px solid transparent;padding:2px 0}
.gtab svg{opacity:.5}
.gtab.act{color:var(--txt);border-bottom-color:var(--acc)}
.gtab.act svg{opacity:1}
.gbody{padding:8px 10px}
.gchart{width:100%;height:52px;display:block}
.g-foot{display:flex;justify-content:space-between;font-size:12px;color:var(--mut);margin-top:4px}
.g-legend{font-size:12px;color:var(--mut);margin-top:3px}
.g-legend span{margin-right:8px}
.traf{padding:4px 12px 6px}
.tstat{display:flex;gap:14px;padding:4px 0 6px}
.tsi{display:flex;flex-direction:column}
.tsi-l{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);line-height:1.3}
.tsi-v{font-size:20px;font-weight:400;color:var(--txt2);line-height:1.2;font-family:monospace}
.tsi-v.hi{color:var(--txt)}
.tr-row{height:var(--rowh);display:flex;align-items:center;gap:8px;padding:0 12px;border-bottom:1px solid var(--rowb)}
.tr-lbl{font-size:14px;color:var(--txt2);min-width:130px}
.tr-val{font-size:14px;color:var(--mut);text-align:right;min-width:52px;font-family:monospace}
.tr-val.hi{color:var(--txt)}
.tr-track{flex:1;height:6px;border-radius:3px;background:var(--rowb);overflow:hidden}
.tr-fill{height:100%;border-radius:3px;transition:width .6s}
.tf-phys{background:linear-gradient(90deg,#2f7d32,#57b25c)}
.tf-dev{background:linear-gradient(90deg,#1e3060,#3f7fd0)}
.dr{display:flex;align-items:center;gap:10px;padding:7px 12px;min-height:38px;border-bottom:1px solid var(--rowb);font-size:14px}
.dd{width:9px;height:9px;border-radius:50%;background:var(--bord);flex-shrink:0}
.dc{color:var(--txt);font-family:monospace;font-weight:700;flex-shrink:0;min-width:58px}
.dmeta{flex:1;min-width:0;display:flex;flex-wrap:wrap;gap:5px}
.chip{font-size:12px;color:var(--mut);border:1px solid var(--bord2);border-radius:4px;padding:1px 7px;white-space:nowrap}
.chip.on{color:var(--ok);border-color:var(--ok)}
.dage{font-size:14px;font-family:monospace;color:var(--mut);flex-shrink:0;min-width:46px;text-align:right}
.da{color:var(--mut);flex:1;font-size:13px}
.lr{display:flex;align-items:center;gap:6px;padding:0 12px;height:var(--rowh);border-bottom:1px solid var(--rowb);cursor:pointer;font-family:monospace;font-size:14px}
.lr:hover{background:var(--hov)}
.lr-hl{background:rgba(88,166,255,.15)!important;transition:background .8s}
.lr-sel{background:rgba(227,179,65,.10)!important;border-left:2px solid var(--gold)}
.lt{min-width:58px;color:var(--mut);font-size:13px;flex-shrink:0}
.ld{color:var(--txt2);flex:1}
.lc{color:var(--txt);flex-shrink:0}
.la2{color:var(--warn);font-weight:700;font-size:13px;flex-shrink:0;min-width:36px;text-align:right}
.lct{color:var(--mut);min-width:26px;text-align:right;font-size:13px;flex-shrink:0}
.lr-chev{color:var(--mut);flex-shrink:0;margin-left:2px;transition:transform .15s;font-size:13px}
.lr.open .lr-chev{transform:rotate(90deg)}
.lexp{display:none;background:var(--bg2);border-bottom:1px solid var(--rowb)}
.lr.open+.lexp{display:block}
.lexp-inner{padding:6px 12px 6px 34px;display:flex;flex-direction:column;gap:3px}
.lexp-c{font-family:monospace;font-size:13px;color:var(--txt2);display:flex;gap:8px}
.lexp-mac{color:var(--acc)}
.lexp-score{color:var(--txt)}
.lexp-name{color:var(--mut)}
.lexp-empty{font-size:13px;color:var(--mut);font-style:italic;padding:3px 0}
.gchart-empty{display:none;text-align:center;font-size:13px;color:var(--mut);padding:16px 0}
#cfg{position:fixed;top:0;right:0;width:min(420px,100vw);height:100%;background:var(--bg);border-left:1px solid var(--bord);padding:20px;overflow-y:auto;z-index:200;transform:translateX(110%);transition:transform .3s cubic-bezier(.4,0,.2,1)}
#cfg.open{transform:none;box-shadow:-8px 0 32px rgba(0,0,0,.5)}
#cfg h2{font-size:19px;font-weight:700;color:var(--txt);margin-bottom:4px}
#cfg .sub{font-size:13px;color:var(--mut);margin-bottom:18px}
.cfg-sec{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.12em;color:var(--acc);margin:22px 0 10px}
.cfg-close{float:right;background:var(--btnbg);border:1px solid var(--btnbd);border-radius:5px;color:var(--txt2);cursor:pointer;padding:5px 12px;font-size:13px;font-family:inherit}
.cfg-close:hover{border-color:var(--warn);color:var(--warn)}
.cfg-lbl{display:block;font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--txt2);margin:14px 0 6px}
.cfg-hint{display:block;font-size:12px;font-weight:400;text-transform:none;letter-spacing:0;color:var(--mut);margin-top:3px}
.cfg-inp{width:100%;background:var(--surf);border:1px solid var(--bord2);border-radius:6px;color:var(--txt);padding:10px 12px;font-family:inherit;font-size:15px;outline:none}
.cfg-inp:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(88,166,255,.2)}
select.cfg-inp{cursor:pointer}
.cfg-btn{width:100%;margin-top:14px;padding:11px;border-radius:6px;border:1px solid var(--acc);background:rgba(88,166,255,.12);color:var(--acc);cursor:pointer;font-size:14px;font-weight:600;font-family:inherit;letter-spacing:.03em}
.cfg-btn:hover{background:var(--acc);color:#fff}
.cfg-btn.sec{border-color:var(--btnbd);color:var(--txt);background:var(--btnbg);margin-top:8px}
.cfg-btn.sec:hover{border-color:var(--txt);color:var(--txt);background:var(--btnbgh)}
.cfg-hr{border:none;border-top:1px solid var(--bord);margin:18px 0}
pre#stats-out{font-size:13px;color:var(--txt2);margin-top:10px;white-space:pre-wrap;line-height:1.6;font-family:monospace}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}
.pill-live{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--acc);animation:pulse 1.5s ease-in-out infinite}
.pill-live i{width:7px;height:7px;border-radius:50%;background:var(--acc);box-shadow:0 0 8px var(--acc);flex-shrink:0}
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
  <span class="state-pill s-baseline" id="bl-badge" style="display:none">BASELINE</span>
  <div class="hsp"></div>
  <button class="icbtn" id="privBtn" onclick="togglePrivacy()" aria-label="Toggle redaction"></button>
  <button class="icbtn" id="themeBtn" title="Toggle light/dark" aria-label="Toggle theme"></button>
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
        <polygon points="110,320 54,0 166,0" fill="var(--wedge)" opacity=".85"/>
        <g clip-path="url(#fn1)">
          <circle cx="110" cy="320" r="70"  fill="none" stroke="var(--grid)" stroke-width=".9"/>
          <circle cx="110" cy="320" r="140" fill="none" stroke="var(--grid)" stroke-width=".9"/>
          <circle cx="110" cy="320" r="210" fill="none" stroke="var(--grid)" stroke-width=".9"/>
          <circle cx="110" cy="320" r="280" fill="none" stroke="var(--grid)" stroke-width=".9"/>
        </g>
        <line x1="110" y1="320" x2="54"  y2="0" stroke="var(--grid)" stroke-width=".9"/>
        <line x1="110" y1="320" x2="166" y2="0" stroke="var(--grid)" stroke-width=".9"/>
        <line x1="110" y1="320" x2="110" y2="0" stroke="var(--grid2)" stroke-width=".7" stroke-dasharray="3,6"/>
        <text x="114" y="253" font-size="7" fill="var(--mut)" font-family="monospace">25m</text>
        <text x="114" y="183" font-size="7" fill="var(--mut)" font-family="monospace">50m</text>
        <text x="114" y="113" font-size="7" fill="var(--mut)" font-family="monospace">75m</text>
        <text x="114" y="43"  font-size="7" fill="var(--mut)" font-family="monospace">100m</text>
        <g id="hist-trails"></g>
        <g id="pinned-trail"></g>
        <g id="live-trail"></g>
        <g id="sec-dots"></g>
        <circle id="ghost" cx="110" cy="295" r="4" fill="none" stroke="var(--ghost)" stroke-width=".8" stroke-dasharray="2,3" class="ghost" style="display:none"/>
        <circle id="tdot" cx="110" cy="295" r="5" fill="#3fb950" filter="url(#glo)" class="tdot" style="display:none"/>
        <g id="callout" style="display:none">
          <line id="co-trace" x1="110" y1="295" x2="168" y2="295" stroke="var(--costr)" stroke-width=".8" stroke-dasharray="4 8"/>
          <polygon id="co-poly" points="168,295 175,282.5 218,282.5 218,307.5 175,307.5" fill="var(--cofill)" stroke="var(--costr)" stroke-width=".8"/>
          <line id="co-top" x1="175" y1="282.5" x2="218" y2="282.5" stroke="var(--cotop)" stroke-width="1.2"/>
          <text id="co-cls" x="178" y="297" font-size="10" fill="var(--cotxt)" font-family="monospace" font-weight="700">--</text>
          <text id="co-info" x="178" y="308" font-size="9" fill="var(--mut)" font-family="monospace">--</text>
        </g>
      </svg>
    </div>
  </div>
  <div class="rh" id="rh"></div>
  <div class="rcol">
    <div class="rscroll">
      <div class="sh" id="sec-scan">
        <span class="sh-l">RF Enrichment</span>
        <label class="tgl" title="On a radar trigger, also sweep BLE + WiFi">
          <input type="checkbox" id="rfTgl"><span class="tgl-t"></span>
        </label>
        <button id="scanBtn" class="hbtn prim" title="Force a sweep now">Sweep now</button>
        <span class="sh-r" id="ccount"></span>
      </div>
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
          <svg width="28" height="12" viewBox="0 0 28 12"><polyline points="0,8 4,7 8,5 12,6 16,3 20,4 24,1 28,2" fill="none" stroke="var(--acc)" stroke-width="1.5" stroke-linejoin="round"/><circle cx="16" cy="3" r="1.5" fill="#8b4513"/><circle cx="24" cy="1" r="1.5" fill="#8b4513"/></svg>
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
      <div class="sh">
        <span class="sh-l">Traffic Baseline</span>
        <select class="shsel" id="bl-dur2" title="Learning duration">
          <option value="1">1 min</option>
          <option value="5" selected>5 min</option>
          <option value="10">10 min</option>
          <option value="15">15 min</option>
          <option value="30">30 min</option>
          <option value="60">60 min</option>
        </select>
        <button class="hbtn prim" id="bl-btn2" onclick="toggleBaseline2()">Start Baseline</button>
        <span class="sh-r" id="traf-state">NO BASELINE</span>
      </div>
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
        <a class="hbtn" href="/api/detlog.jsonl" download style="text-decoration:none">DL</a>
        <button class="hbtn" onclick="clearDetLog()">CLR</button>
        <span class="sh-r" id="dlog-cnt">0</span>
      </div>
      <div id="det-log"></div>
    </div>
  </div>
</main>
<div id="cfg">
  <button class="cfg-close" onclick="document.getElementById('cfg').classList.remove('open')">close</button>
  <h2>Radar Config</h2>
  <p class="sub">Detection parameters</p>
  <div class="cfg-sec">Detection</div>
  <label class="cfg-lbl">Max Distance
    <span class="cfg-hint">Ignore targets beyond this range. 10-100 m</span></label>
  <input class="cfg-inp" type="number" id="c-md" min="10" max="100">
  <label class="cfg-lbl">Direction
    <span class="cfg-hint">Which way a target must travel to count</span></label>
  <select class="cfg-inp" id="c-dir">
    <option value="0">Away from sensor</option>
    <option value="1">Towards sensor</option>
    <option value="2">Both directions</option>
  </select>
  <label class="cfg-lbl">Min Speed
    <span class="cfg-hint">Slower targets are ignored. 0-120 km/h</span></label>
  <input class="cfg-inp" type="number" id="c-ms" min="0" max="120">
  <label class="cfg-lbl">Report Delay
    <span class="cfg-hint">Sensor-side hold before reporting. 0-255</span></label>
  <input class="cfg-inp" type="number" id="c-dl" min="0" max="255">
  <label class="cfg-lbl">Distance Scale
    <span class="cfg-hint">Multiplier on reported range. 1.0 is uncorrected. 0.1-5.0</span></label>
  <input class="cfg-inp" type="number" id="c-ks" min="0.1" max="5" step="0.05">

  <div class="cfg-sec">Sensitivity</div>
  <label class="cfg-lbl">Trigger Count
    <span class="cfg-hint">Consecutive hits before a target is reported. 1-10</span></label>
  <input class="cfg-inp" type="number" id="c-tr" min="1" max="10">
  <label class="cfg-lbl">SNR Threshold
    <span class="cfg-hint">Lower triggers more easily. Sensor default is 4</span></label>
  <select class="cfg-inp" id="c-snr">
    <option value="0">0 - most sensitive</option>
    <option value="1">1</option>
    <option value="2">2</option>
    <option value="3">3</option>
    <option value="4">4 - default</option>
    <option value="5">5</option>
    <option value="6">6</option>
    <option value="7">7</option>
    <option value="8">8 - least sensitive</option>
  </select>

  <div class="cfg-sec">Alarm</div>
  <label class="cfg-lbl">Alarm Distance
    <span class="cfg-hint">Raise the alarm inside this range. 1-100 m</span></label>
  <input class="cfg-inp" type="number" id="c-ad" min="1" max="100">
  <label class="cfg-lbl">Alarm Speed
    <span class="cfg-hint">Raise the alarm above this speed. 0-80 m/s</span></label>
  <input class="cfg-inp" type="number" id="c-as" min="0" max="80" step="0.1">
  <label class="cfg-lbl">Alarm Angle
    <span class="cfg-hint">Targets wider than this off boresight do not alarm. 1-90 deg</span></label>
  <input class="cfg-inp" type="number" id="c-aa" min="1" max="90">
  <label class="cfg-lbl">Alarm Class
    <span class="cfg-hint">Restrict the alarm to one classified target type</span></label>
  <select class="cfg-inp" id="c-fc">
    <option value="0">Any class</option>
    <option value="1">Person only</option>
    <option value="2">Vehicle only</option>
  </select>

  <div class="cfg-sec">Mapping</div>
  <label class="cfg-lbl">Boresight Heading
    <span class="cfg-hint">True bearing the sensor points at, from a phone compass app stood at the node. 0-359 deg, blank = unset. Targets get map coordinates only once this is set and GPS has a fix.</span></label>
  <input class="cfg-inp" type="number" id="c-hd" min="0" max="359" step="1" placeholder="unset">
  <div id="hdg-out" style="font-size:12px;color:var(--mut);margin-top:6px"></div>

  <div class="cfg-sec">RF Enrichment</div>
  <label class="cfg-lbl">Sweep Cooldown
    <span class="cfg-hint">Minimum gap between BLE/WiFi sweeps. 0-600 s</span></label>
  <input class="cfg-inp" type="number" id="c-cd" min="0" max="600">
  <label class="cfg-lbl">Linger
    <span class="cfg-hint">Hold TRIGGERED this long after the last frame. 1-60 s</span></label>
  <input class="cfg-inp" type="number" id="c-lg" min="1" max="60">
  <label class="cfg-lbl">RSSI Floor
    <span class="cfg-hint">Drop devices weaker than this. -95 dBm is about 100 m line of sight</span></label>
  <input class="cfg-inp" type="number" id="c-rf" min="-100" max="-30">
  <label class="cfg-lbl">BLE Dwell
    <span class="cfg-hint">Listen window per sweep. Longer catches slow advertisers. 500-10000 ms</span></label>
  <input class="cfg-inp" type="number" id="c-bd" min="500" max="10000" step="100">
  <button class="cfg-btn" onclick="saveConfig()">Save Config</button>
  <div id="apply-out" style="font-size:12px;color:var(--mut);margin-top:6px"></div>
  <button class="cfg-btn sec" onclick="loadStats()">Load Stats</button>
  <pre id="stats-out"></pre>
  <div class="cfg-sec">Sensor Readback</div>
  <pre id="sens-out"></pre>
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
  <div id="bl-progress" style="display:none;font-size:13px;color:var(--gold);margin-top:8px">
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

var APPLY=['not applied','applying...','applied','sensor rejected or did not answer'];
function renderApply(d){
  var el=document.getElementById('apply-out');
  if(!el)return;
  var st=APPLY[d.applyState]||'unknown';
  var age=d.applyAge?' ('+Math.round(d.applyAge/1000)+'s ago)':'';
  el.textContent='Sensor config: '+st+age+(d.fw?' · fw '+d.fw:'');
  el.style.color=d.applyState===3?'var(--dang)':'var(--mut)';
  var s=d.sensor||{};
  document.getElementById('sens-out').textContent=
    'maxDist '+s.maxDist+' m\ndir     '+s.dir+' (0 away, 1 approach, 2 both)\nminSpd  '+
    s.minSpd+' km/h\ndelay   '+s.delay+' s\ntrigger '+s.trigger+'\nsnr     '+s.snr;
}
var COMPASS=['N','NNE','NE','ENE','E','ESE','SE','SSE','S','SSW','SW','WSW','W','WNW','NW','NNW'];
function renderHeading(h){
  var el=document.getElementById('hdg-out');
  if(!el)return;
  if(!(h>=0)){el.textContent='Heading unset -- targets have no map coordinates';el.style.color='var(--gold)';return;}
  el.textContent='Boresight '+(+h).toFixed(0)+' deg ('+COMPASS[Math.round(h/22.5)%16]+') -- beam covers '
    +(((h-10)%360+360)%360).toFixed(0)+' to '+((h+10)%360).toFixed(0)+' deg';
  el.style.color='var(--mut)';
}
function loadConfig(){
  return fetch('/api/radar/config').then(function(r){return r.json()}).then(function(d){
    document.getElementById('c-md').value=d.maxDist;
    document.getElementById('c-dir').value=d.dir;
    document.getElementById('c-ms').value=d.minSpd;
    document.getElementById('c-dl').value=d.delay;
    document.getElementById('c-ks').value=d.distScale;
    document.getElementById('c-tr').value=d.trigger;
    document.getElementById('c-snr').value=d.snr;
    document.getElementById('c-ad').value=d.alarmDist;
    document.getElementById('c-as').value=d.alarmSpd;
    document.getElementById('c-aa').value=d.alarmAng;
    document.getElementById('c-hd').value=(d.heading>=0?d.heading:'');
    renderHeading(d.heading);
    document.getElementById('c-fc').value=d.filterCls;
    document.getElementById('c-cd').value=d.rfCooldown;
    document.getElementById('c-lg').value=d.linger;
    document.getElementById('c-rf').value=d.rssiFloor;
    document.getElementById('c-bd').value=d.bleDwell;
    var t=document.getElementById('rfTgl');if(t)t.checked=!!d.rfEnrich;
    renderApply(d);
    return d;
  }).catch(function(e){console.error('radar config load failed',e);});
}
loadConfig();
fetch('/api/info').then(function(r){return r.json()}).then(function(d){
  document.getElementById('node-id').textContent=d.node||'--';
}).catch(function(){});

function formConfig(){
  return {maxDist:+document.getElementById('c-md').value,
    dir:+document.getElementById('c-dir').value,minSpd:+document.getElementById('c-ms').value,
    delay:+document.getElementById('c-dl').value,distScale:+document.getElementById('c-ks').value,
    trigger:+document.getElementById('c-tr').value,
    snr:+document.getElementById('c-snr').value,alarmDist:+document.getElementById('c-ad').value,
    alarmSpd:+document.getElementById('c-as').value,
    alarmAng:+document.getElementById('c-aa').value,
    heading:(document.getElementById('c-hd').value===''?-1:+document.getElementById('c-hd').value),
    filterCls:+document.getElementById('c-fc').value,
    rfEnrich:!!document.getElementById('rfTgl').checked,
    rfCooldown:+document.getElementById('c-cd').value,
    linger:+document.getElementById('c-lg').value,
    rssiFloor:+document.getElementById('c-rf').value,
    bleDwell:+document.getElementById('c-bd').value};
}
function postConfig(body){
  return fetch('/api/radar/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)}).then(function(r){return r.json()});
}
function saveConfig(){
  var el=document.getElementById('apply-out');
  el.textContent='Sensor config: applying...';
  postConfig(formConfig()).then(function(d){
    if(!d.queued){el.textContent='Sensor config: '+(d.error||'not queued');el.style.color='var(--dang)';return;}
    setTimeout(loadConfig,1200);
  }).catch(function(e){el.textContent='Sensor config: request failed';el.style.color='var(--dang)';console.error(e);});}
function saveRfToggle(){
  var b=formConfig();
  b.rfEnrich=!!document.getElementById('rfTgl').checked;
  postConfig(b).catch(function(e){console.error('rf toggle save failed',e);});}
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
var EYE='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1.8 12S5.5 5 12 5s10.2 7 10.2 7-3.7 7-10.2 7S1.8 12 1.8 12z"/><circle cx="12" cy="12" r="3"/></svg>';
var EYEOFF='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.9 5.2A9.8 9.8 0 0112 5c6.5 0 10.2 7 10.2 7a17 17 0 01-3.2 4.1M6.2 6.7A17 17 0 001.8 12S5.5 19 12 19a9.6 9.6 0 004.2-.9"/><path d="M9.9 9.9a3 3 0 004.2 4.2"/><path d="M2 2l20 20"/></svg>';
function updatePrivacyBtn(){
  var btn=document.getElementById('privacy-btn');
  if(btn){
    btn.textContent=privacyMode?'Redact: ON':'Redact: OFF';
    btn.style.background=privacyMode?'var(--goldbg)':'var(--btnbg)';
    btn.style.borderColor=privacyMode?'var(--ok)':'var(--btnbd)';
    btn.style.color=privacyMode?'var(--ok)':'var(--txt)';
  }
  var ic=document.getElementById('privBtn');
  if(ic){
    ic.innerHTML=privacyMode?EYEOFF:EYE;
    ic.style.color=privacyMode?'var(--ok)':'';
    ic.title=privacyMode?'Redact ON — MACs and names hidden':'Redact OFF — showing MACs and names';
  }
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
  document.getElementById('co-poly').setAttribute('stroke',alarm?'#8b4513':'var(--costr)');
  var tl=document.getElementById('co-top');
  tl.setAttribute('x1',topLine.x1);tl.setAttribute('y1',topLine.y1);
  tl.setAttribute('x2',topLine.x2);tl.setAttribute('y2',topLine.y2);
  tl.setAttribute('stroke',alarm?'var(--warn)':'var(--cotop)');
  var clsEl=document.getElementById('co-cls');
  clsEl.setAttribute('x',clsX);clsEl.setAttribute('y',cy-1);clsEl.textContent=clsName;
  clsEl.setAttribute('fill',alarm?'var(--cotxt)':'var(--mut)');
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
  var cc=document.getElementById('ccount');
  if(state==='run'){b.disabled=true;b.textContent='Sweeping…';
    if(cc)cc.innerHTML='<span class="pill-live"><i></i>Sweeping</span>';}
  else if(state==='busy'){b.disabled=true;b.textContent='Busy';setTimeout(function(){setScanBtn('idle');},1500);}
  else{b.disabled=false;b.textContent='Sweep now';
    if(cc&&cc.querySelector('.pill-live'))cc.textContent='';}
}
(function(){
  var t=document.getElementById('rfTgl');
  if(t)t.addEventListener('change',saveRfToggle);
})();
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
    var clsColors=['var(--mut)','var(--ok)','var(--warn)','var(--gold)'];
    var clsEl=document.getElementById('scls');
    clsEl.textContent=clsMap[cls]||'--';
    clsEl.style.color=clsColors[cls]||'var(--mut)';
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
    var dotColor=pct>70?'var(--warn)':pct>40?'var(--gold)':'var(--bord)';
    var chLabel=c.wifi?'WiFi'+(c.ch?'\u00b7'+c.ch:''):'BLE';
    var mac=privacyMode?'XX:XX':c.mac;
    var nm=privacyMode?'REDACTED':(c.name||'');
    var mf=c.manuf||'';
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
    var col=b.a>0?'var(--hmal)':'var(--hmhi)';
    if(b.n===0)col='var(--hm0)';
    h+='<rect x="'+x+'" y="'+(44-bh)+'" width="'+barW+'" height="'+Math.max(bh,1)+'" fill="'+col+'"/>';
  });
  svg.innerHTML='<line x1="0" y1="22" x2="220" y2="22" stroke="var(--bord)" stroke-width=".5"/>'+h;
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
  var h='<line x1="0" y1="22" x2="220" y2="22" stroke="var(--bord)" stroke-width=".5" stroke-dasharray="3,4"/>';
  h+='<polyline points="'+pts.join(' ')+'" fill="none" stroke="var(--acc)" stroke-width="1.5" stroke-linejoin="round"/>';
  recent.forEach(function(ev,i){
    if(ev.alarm){
      var d=isFinite(ev.dist)?ev.dist:0;
      var x=(i/(recent.length-1))*220;
      var y=44-((d/100)*44);
      h+='<circle cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="2.5" fill="var(--hmal)"/>';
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
      var fill='var(--hm0)';
      if(g.n>0)fill=g.a>0?(g.a>1?'var(--hmal2)':'var(--hmal)'):(g.n>2?'var(--hmhi)':'var(--hmlo)');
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
  var btn2=document.getElementById('bl-btn2');
  var sel2=document.getElementById('bl-dur2');
  if(st==='learning'){
    var el2=d.elapsed||0,tot2=d.duration||0;
    stEl.innerHTML='<span class="pill-live"><i></i>LEARNING '+el2+'/'+tot2+'s</span>';
    stEl.style.color='';
    document.getElementById('bl-elapsed').textContent=el2;
    document.getElementById('bl-total').textContent=tot2;
    prog.style.display='block';btn.textContent='Stop';blLearning=true;
    if(btn2){btn2.textContent='Stop';btn2.classList.remove('prim');}
    if(sel2)sel2.disabled=true;
    dpmEl.textContent='--';devnEl.textContent='--';
  } else if(st==='established'){
    stEl.textContent='ESTABLISHED';stEl.style.color='var(--ok)';
    prog.style.display='none';btn.textContent='Restart';blLearning=false;
    if(btn2){btn2.textContent='Restart';btn2.classList.remove('prim');}
    if(sel2)sel2.disabled=false;
    dpmEl.textContent=d.detPerMin!=null?d.detPerMin.toFixed(1):'--';
    dpmEl.className='tsi-v hi';
    var devNow=d.avgDevices!=null&&d.devRatio!=null?Math.round(d.avgDevices*d.devRatio):'--';
    devnEl.textContent=devNow;
    devnEl.className='tsi-v hi';
  } else {
    stEl.textContent='NO BASELINE';stEl.style.color='var(--mut)';
    prog.style.display='none';btn.textContent='Start Baseline';blLearning=false;
    if(btn2){btn2.textContent='Start Baseline';btn2.classList.add('prim');}
    if(sel2)sel2.disabled=false;
    dpmEl.textContent='--';dpmEl.className='tsi-v';
    devnEl.textContent='--';devnEl.className='tsi-v';
  }
  var blb=document.getElementById('bl-badge');
  if(blb){if(st==='learning'){blb.style.display='';blb.textContent='BASELINE '+(d.elapsed||0)+'/'+(d.duration||0)+'s';}else{blb.style.display='none';}}
  var sb=document.getElementById('scanBtn');
  if(sb){if(st==='learning'){sb.disabled=true;sb.textContent='Baseline';}else if(!scanBusy){sb.disabled=false;sb.textContent='Sweep now';}}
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
    var col=p.alive?'var(--ok)':'var(--mut)';
    var ms=p.age_ms||0;var age=ms<60000?Math.round(ms/1000)+'s':Math.round(ms/60000)+'m';
    var ty=p.type||'?';
    var tcol=ty==='RADAR'?'var(--gold)':(ty==='DIGI'?'var(--acc)':'var(--mut)');
    var c=[];
    if(p.radar)c.push('<span class="chip">'+p.radar+'</span>');
    c.push('<span class="chip">'+(p.dets||0)+' det</span>');
    if(p.alms)c.push('<span class="chip" style="color:var(--warn);border-color:var(--warn)">'+p.alms+' alm</span>');
    if(p.gps)c.push('<span class="chip'+(p.gps==='LOCKED'?' on':'')+'">GPS '+p.gps+'</span>');
    if(p.temp)c.push('<span class="chip">'+p.temp+'&deg;C</span>');
    return '<div class="dr"><div class="dd" style="background:'+col+'"></div>'+
      '<span class="dc">'+p.id+'</span>'+
      '<span class="state-pill" style="color:'+tcol+';border-color:'+tcol+'">'+ty+'</span>'+
      '<div class="dmeta">'+c.join('')+'</div>'+
      '<span class="dage">'+age+'</span></div>';
  }).join('');
}
function pollMesh(){fetch('/api/mesh').then(function(r){return r.json()}).then(renderMesh).catch(function(e){if(console.debug)console.debug('mesh poll fail',e);});}
setInterval(pollMesh,5000);pollMesh();
var meshBtn=document.getElementById('meshStatusBtn');
if(meshBtn)meshBtn.onclick=function(){var b=this;b.disabled=true;b.textContent='Pinging…';
  fetch('/api/mesh/status-all',{method:'POST'}).catch(function(e){if(console.debug)console.debug('status-all fail',e);}).finally(function(){
    setTimeout(function(){pollMesh();b.disabled=false;b.textContent='Ping Nodes';},2500);});};
function startBaseline(dur){
  if(blLearning){
    fetch('/api/baseline/stop',{method:'POST'}).then(pollBaseline);
  } else {
    fetch('/api/baseline/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({duration:dur})}).then(pollBaseline);
  }
}
function toggleBaseline(){
  startBaseline(parseInt(document.getElementById('bl-dur').value)||5);
}
function toggleBaseline2(){
  startBaseline(parseInt(document.getElementById('bl-dur2').value)||5);
}

updatePrivacyBtn();

(function(){
  var root=document.documentElement,btn=document.getElementById('themeBtn');
  var MOON='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z"/></svg>';
  var SUN='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4.2"/><path d="M12 2v2.4M12 19.6V22M2 12h2.4M19.6 12H22M4.9 4.9l1.7 1.7M17.4 17.4l1.7 1.7M19.1 4.9l-1.7 1.7M6.6 17.4l-1.7 1.7"/></svg>';
  function apply(t){root.setAttribute('data-theme',t);if(btn)btn.innerHTML=(t==='dark'?SUN:MOON);}
  apply(localStorage.getItem('theme')||'dark');
  if(btn)btn.onclick=function(){
    var t=root.getAttribute('data-theme')==='dark'?'light':'dark';
    localStorage.setItem('theme',t);apply(t);
  };
})();

(function(){
  var handle=document.getElementById('rh');
  var lcol=document.getElementById('lcol');
  var dragging=false,startX,startW;
  function clampW(w){return Math.max(200,Math.min(window.innerWidth-260,w));}
  function setW(w){w=clampW(w);lcol.style.width=w+'px';return w;}
  var saved=parseInt(localStorage.getItem('lcolW'),10);
  if(saved>0)setW(saved);
  function begin(x){
    dragging=true;startX=x;startW=lcol.offsetWidth;handle.classList.add('drag');
    document.body.style.cursor='col-resize';document.body.style.userSelect='none';
  }
  function move(x){if(dragging)setW(startW+(x-startX));}
  function end(){
    if(!dragging)return;
    dragging=false;handle.classList.remove('drag');
    document.body.style.cursor='';document.body.style.userSelect='';
    localStorage.setItem('lcolW',String(lcol.offsetWidth));
  }
  handle.addEventListener('mousedown',function(e){begin(e.clientX);e.preventDefault();});
  document.addEventListener('mousemove',function(e){move(e.clientX);});
  document.addEventListener('mouseup',end);
  handle.addEventListener('touchstart',function(e){begin(e.touches[0].clientX);e.preventDefault();});
  document.addEventListener('touchmove',function(e){move(e.touches[0].clientX);});
  document.addEventListener('touchend',end);
  handle.addEventListener('dblclick',function(){localStorage.removeItem('lcolW');lcol.style.width='280px';});
  window.addEventListener('resize',function(){setW(lcol.offsetWidth);});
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
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(2000));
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
    char pos[32] = "";
    RadarFix fix;
    bool haveFix = radarTargetFix(s, fix);
    if (haveFix)
        snprintf(pos, sizeof(pos), " %.6f,%.6f", fix.lat, fix.lon);

    TriReport self;
    self.nodeId = getNodeId();
    self.self   = true;
    self.rxMs   = millis();
    self.distM  = s.distance_m;
    if (haveFix) {
        self.tgtLat = fix.lat;
        self.tgtLon = fix.lon;
        self.hasTgtFix = true;
        self.bearingDeg = fix.bearing;
    }
    self.hasNodePos = radarNodeFix(self.nodeLat, self.nodeLon);
    if (isfinite(self.distM) && self.distM > 0.0f) triIngest(self);

    char buf[144];
    snprintf(buf, sizeof(buf), "%s DET %.0fm %.0fkm/h %.0f\xC2\xB0 %s %s%s%s",
        getNodeId().c_str(),
        isnan(s.distance_m) ? 0.0f : s.distance_m,
        isnan(s.speed_mps)  ? 0.0f : s.speed_mps * 3.6f,
        isnan(s.angle_deg)  ? 0.0f : s.angle_deg,
        s.direction > 0 ? "twd" : "awy",
        cls,
        s.alarm ? " ALM" : "",
        pos);
    sendToMeshSerial(String(buf), false);
}

void sendRadarScanResult(const DetectionEvent &ev, uint32_t triggerT) {
    static const int MAX_CAND = 3;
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
    char done[112];
    const uint32_t lagMs = (triggerT && millis() > triggerT) ? (millis() - triggerT) : 0;
    snprintf(done, sizeof(done), "%s SCAN done: %d WiFi %d BLE %d moving +%lums",
        getNodeId().c_str(), wifiN, bleN, movN, (unsigned long)lagMs);
    sendToMeshSerial(String(done), false);
}

void broadcastToLog(const String &msg) {
    String ts   = getFormattedTimestamp();
    String line = "[" + ts + "] " + msg;
    if (logBuffer.size() >= 200) logBuffer.pop_front();
    logBuffer.push_back(line);
    if (logWs.count() > 0) logWs.textAll(line);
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

            String gpsField = getField("GPS:");
            if (gpsField == "LOCKED" || gpsField == "LOST") {
                peer.gpsState = gpsField;
            } else if (gpsField.length() > 0) {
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

            String plat = getField("LAT:");
            String plon = getField("LON:");
            if (plat.length() && plon.length()) {
                peer.lat    = plat.toDouble();
                peer.lon    = plon.toDouble();
                peer.hasPos = (peer.lat != 0.0 || peer.lon != 0.0);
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
        char hdg[16];
        if (radarHeadingDeg < 0.0f) snprintf(hdg, sizeof(hdg), "UNSET");
        else                        snprintf(hdg, sizeof(hdg), "%.0f", radarHeadingDeg);
        char pos[40] = "";
        double slat, slon;
        if (radarNodeFix(slat, slon))
            snprintf(pos, sizeof(pos), " LAT:%.6f LON:%.6f", slat, slon);
        char buf[272];
        snprintf(buf, sizeof(buf),
            "%s: STATUS: TYPE:RADAR RADAR:%s SCAN:%s GPS:%s%s HDG:%s Temp:%.0fC Up:%lu DETS:%lu ALMS:%lu",
            getNodeId().c_str(),
            radarSt,
            (radarState != RadarState::IDLE) ? "Y" : "N",
            gpsValid ? "LOCKED" : "LOST",
            pos,
            hdg,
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
        float   newHdg  = radarHeadingDeg;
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
        parseF("HDG",  newHdg);
        parseU8("CLS", newCls);

        if (newDist <= 0 || newDist > 200 ||
            newSpd  <= 0 || newSpd  > 50  ||
            newAng  <= 0 || newAng  > 90  ||
            newHdg  < -1 || newHdg >= 360 ||
            newCls  > 2) {
            sendToMeshSerial(getNodeId() + ": RADAR_CONFIG_ACK:ERR Invalid params", false);
        } else {
            alarmDistM        = newDist;
            alarmSpeedMps     = newSpd;
            alarmAngleDeg     = newAng;
            radarHeadingDeg   = (newHdg < 0) ? -1.0f : newHdg;
            filterTargetClass = newCls;
            prefs.putFloat("rAlarmDist", newDist);
            prefs.putFloat("rAlarmSpd",  newSpd);
            prefs.putFloat("rAlarmAng",  newAng);
            prefs.putFloat("rHeading",   radarHeadingDeg);
            prefs.putUChar("rFilterCls", newCls);
            char ack[144];
            snprintf(ack, sizeof(ack),
                "%s: RADAR_CONFIG_ACK:OK DIST=%.1f SPD=%.1f ANG=%.1f HDG=%.1f CLS=%u",
                getNodeId().c_str(), newDist, newSpd, newAng, radarHeadingDeg, newCls);
            sendToMeshSerial(String(ack), false);
        }

    } else if (cmd.startsWith("DET ") && looksLikeNodeId(senderId)) {
        TriReport r;
        r.nodeId = senderId;
        r.rxMs   = millis();
        r.self   = false;

        int mIdx = cmd.indexOf('m');
        if (mIdx > 4) r.distM = cmd.substring(4, mIdx).toFloat();

        int degIdx = cmd.indexOf("\xC2\xB0");
        if (degIdx > 0) {
            int sp = cmd.lastIndexOf(' ', degIdx);
            if (sp >= 0) r.bearingDeg = cmd.substring(sp + 1, degIdx).toFloat();
        }

        int comma = cmd.lastIndexOf(',');
        if (comma > 0) {
            int sp = cmd.lastIndexOf(' ', comma);
            if (sp >= 0) {
                double la = cmd.substring(sp + 1, comma).toDouble();
                double lo = cmd.substring(comma + 1).toDouble();
                if (la != 0.0 || lo != 0.0) {
                    r.tgtLat = la; r.tgtLon = lo; r.hasTgtFix = true;
                }
            }
        }

        if (meshPeersMutex && xSemaphoreTake(meshPeersMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            auto it = meshPeers.find(senderId);
            if (it != meshPeers.end() && it->second.hasPos) {
                r.nodeLat = it->second.lat;
                r.nodeLon = it->second.lon;
                r.hasNodePos = true;
            }
            xSemaphoreGive(meshPeersMutex);
        }

        if (isfinite(r.distM) && r.distM > 0.0f) triIngest(r);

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
    if (serial1Mutex != nullptr && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
      while (MESH_SERIAL.available()) {
        rxChunk += (char)MESH_SERIAL.read();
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
        prunePeersLocked();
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
        200, "text/html", reinterpret_cast<const uint8_t *>(RADAR_UI_HTML), sizeof(RADAR_UI_HTML) - 1);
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
    if (doc["ssid"].is<const char*>()) prefs.putString("apSsid", doc["ssid"].as<const char*>());
    if (doc["pass"].is<const char*>()) prefs.putString("apPass", doc["pass"].as<const char*>());
    req->send(200, "application/json", "{\"ok\":true}");
}

// ── Radar config REST ─────────────────────────────────────────────────────────
static void handleRadarConfigGet(AsyncWebServerRequest *req) {
    StaticJsonDocument<640> doc;
    doc["maxDist"]   = prefs.getUChar("rMaxDist",  80);
    doc["dir"]       = prefs.getUChar("rDir",       2);
    doc["minSpd"]    = prefs.getUChar("rMinSpd",    1);
    doc["delay"]     = prefs.getUChar("rDelay",     1);
    doc["trigger"]   = prefs.getUChar("rTrigger",   1);
    doc["snr"]       = prefs.getUChar("rSnr",       4);
    doc["alarmDist"] = prefs.getFloat("rAlarmDist", 50.0f);
    doc["alarmSpd"]  = prefs.getFloat("rAlarmSpd",   5.0f);
    doc["alarmAng"]  = alarmAngleDeg;
    doc["heading"]   = radarHeadingDeg;
    doc["tri"]       = triEnabled();
    doc["triWindow"] = triWindowMs();
    doc["filterCls"] = filterTargetClass;
    doc["distScale"] = kdist;
    doc["rfEnrich"]  = rfEnrichEnabled.load();
    doc["rfCooldown"]= rfCooldownMs.load() / 1000;
    doc["linger"]    = radarLingerMs.load() / 1000;
    doc["rssiFloor"] = scanRssiFloor.load();
    doc["bleDwell"]  = bleDwellMs.load();

    doc["applyState"] = radarApplyState.load();
    doc["applyAge"]   = radarApplyAtMs.load() ? (millis() - radarApplyAtMs.load()) : 0;
    doc["fw"]         = radarFirmwareString();

    JsonObject sen = doc.createNestedObject("sensor");
    sen["maxDist"] = sensor.configParameters.maxdistance;
    sen["dir"]     = sensor.configParameters.direction;
    sen["minSpd"]  = sensor.configParameters.minspeed;
    sen["delay"]   = sensor.configParameters.delaytime;
    sen["trigger"] = sensor.configParameters.triggertimes;
    sen["snr"]     = sensor.configParameters.snrthreshold;

    String out; serializeJson(doc, out);
    req->send(200, "application/json", out);
}

template <typename T>
static T clampVal(T v, T lo, T hi) { return v < lo ? lo : (v > hi ? hi : v); }

static void handleRadarConfigPost(AsyncWebServerRequest *req, JsonVariant &json) {
    RadarSensorCfg cfg;
    cfg.maxDist = clampVal<uint8_t>(json["maxDist"] | 80, 10, 100);
    cfg.dir     = clampVal<uint8_t>(json["dir"]     |  2,  0,   2);
    cfg.minSpd  = clampVal<uint8_t>(json["minSpd"]  |  1,  0, 120);
    cfg.delay   = json["delay"]   | 1;
    cfg.trigger = clampVal<uint8_t>(json["trigger"] |  1, 1, 255);
    cfg.snr     = clampVal<uint8_t>(json["snr"]     |  4, 0,   8);

    float   alarmDist = clampVal<float>(json["alarmDist"] | 50.0f, 1.0f, 200.0f);
    float   alarmSpd  = clampVal<float>(json["alarmSpd"]  |  5.0f, 0.0f,  80.0f);
    float   alarmAng  = clampVal<float>(json["alarmAng"]  | 90.0f, 1.0f,  90.0f);
    uint8_t filterCls = json["filterCls"].is<uint8_t>()
                        ? clampVal<uint8_t>(json["filterCls"].as<uint8_t>(), 0, 2) : 0;
    float   distScale = clampVal<float>(json["distScale"] | 1.0f, 0.1f, 5.0f);
    float   heading   = json["heading"] | radarHeadingDeg;
    heading = (heading < 0.0f) ? -1.0f : fmodf(heading, 360.0f);

    bool queued = radarQueueSensorConfig(cfg);

    alarmDistM        = alarmDist;
    alarmSpeedMps     = alarmSpd;
    alarmAngleDeg     = alarmAng;
    radarHeadingDeg   = heading;
    filterTargetClass = filterCls;
    kdist             = distScale;
    prefs.putFloat("rHeading", heading);

    triSetEnabled(json["tri"].is<bool>() ? json["tri"].as<bool>() : triEnabled());
    if (json["triWindow"].is<uint32_t>()) triSetWindowMs(json["triWindow"].as<uint32_t>());
    if (json["resetPos"].is<bool>() && json["resetPos"].as<bool>()) triResetNodePos();

    bool     rfOn = json["rfEnrich"].is<bool>() ? json["rfEnrich"].as<bool>() : true;
    uint32_t cdS  = json["rfCooldown"] | 15;
    uint32_t lgS  = json["linger"]     | 3;
    if (cdS > 600) cdS = 600;
    if (lgS < 1)   lgS = 1;
    if (lgS > 60)  lgS = 60;
    rfEnrichEnabled.store(rfOn);
    rfCooldownMs.store(cdS * 1000);
    radarLingerMs.store(lgS * 1000);
    prefs.putBool("rfEnrich", rfOn);
    prefs.putUInt("rfCooldown", cdS);
    prefs.putUInt("rLinger", lgS);

    int      floorDbm = json["rssiFloor"] | -95;
    uint32_t dwellMs  = json["bleDwell"]  | 2000;
    if (floorDbm < -100) floorDbm = -100;
    if (floorDbm > -30)  floorDbm = -30;
    if (dwellMs < 500)   dwellMs = 500;
    if (dwellMs > 10000) dwellMs = 10000;
    scanRssiFloor.store(floorDbm);
    bleDwellMs.store(dwellMs);
    prefs.putInt("rssiFloor", floorDbm);
    prefs.putUInt("bleDwell", dwellMs);

    saveRadarPrefs(cfg.maxDist, cfg.dir, cfg.minSpd, cfg.delay, cfg.trigger, cfg.snr,
                   alarmDist, alarmSpd, alarmAng, filterCls, distScale);

    StaticJsonDocument<96> resp;
    resp["ok"]     = queued;
    resp["queued"] = queued;
    if (!queued) resp["error"] = "sensor config busy";
    String out; serializeJson(resp, out);
    req->send(queued ? 202 : 503, "application/json", out);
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

    if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
        bool first = true;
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
            addEventFix(o, ev);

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
    server.on("/api/tri", HTTP_GET, [](AsyncWebServerRequest *req) {
        req->send(200, "application/json", triJson());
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
