#include "network.h"
#include "hardware.h"
#include "radar.h"
#include <ArduinoJson.h>
#include <deque>

// ── Mesh serial ───────────────────────────────────────────────────────────────
HardwareSerial   MeshSerial(0);   // UART0 — USB CDC handles console on both platforms
AsyncWebServer   server(80);
AsyncWebSocket   logWs("/log");
SemaphoreHandle_t serial1Mutex = nullptr;
static std::deque<String> logBuffer;  // replay buffer for late-joining log WS clients

// ── BLE (optional radar BLE connect mode, same as sample) ────────────────────
static NimBLEClient *bleClient   = nullptr;
static NimBLERemoteCharacteristic *notifyChar = nullptr;
static String lastBleAddr        = "";
static int    lastRssi           = 0;

struct BLEScanResult { String addr, name; int rssi; };

StaticSemaphore_t bleScanMutexBuf;
SemaphoreHandle_t bleScanMutex;

// ── Web UI HTML ────────────────────────────────────────────────────────────────
static const char INDEX_HTML[] PROGMEM = R"HTML(
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RADARNODE</title>
<style>
:root{--bg:#000;--card:#020c02;--border:rgba(57,255,20,0.14);--bright:#39ff14;--ink:#a9ffb0;--mut:#3d7a44;--alarm:#ff2020}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;background:var(--bg);color:var(--ink);font-family:ui-monospace,Menlo,Monaco,"Roboto Mono","Courier New",monospace;overflow:hidden}
.hdr{display:flex;justify-content:space-between;align-items:center;padding:8px 12px;border-bottom:1px solid var(--border);background:#000;position:relative;z-index:10;min-height:42px}
.hdr-title{color:var(--bright);font-weight:900;font-size:.95em;letter-spacing:.06em}
.hdr-right{display:flex;gap:8px;align-items:center}
.dot{width:8px;height:8px;border-radius:50%;background:var(--mut);flex-shrink:0}
.dot.on{background:var(--bright);box-shadow:0 0 6px var(--bright)}
.dot.alarm{background:var(--alarm);box-shadow:0 0 8px var(--alarm)}
.dot-lbl{font-size:10px;color:var(--mut);margin-left:-3px;margin-right:2px}
#alarmBar{height:3px;background:transparent;transition:background .2s}
#alarmBar.active{background:var(--alarm);box-shadow:0 0 10px var(--alarm)}
.panels{position:fixed;top:45px;left:0;right:0;bottom:44px;overflow:hidden}
.panel{position:absolute;inset:0;overflow-y:auto;display:none;padding:10px 12px 6px}
.panel.active{display:block}
.nav{display:flex;position:fixed;bottom:0;left:0;right:0;border-top:1px solid var(--border);background:#000}
.nav-btn{flex:1;padding:10px 0;text-align:center;font-size:11px;letter-spacing:.1em;color:var(--mut);cursor:pointer;background:transparent;border:none;font-family:inherit;border-top:2px solid transparent}
.nav-btn.active{color:var(--bright);border-top-color:var(--bright)}
.card{background:var(--card);border:1px solid var(--border);border-radius:3px;padding:10px;margin-bottom:10px}
.radar-wrap{max-width:500px;margin:0 auto}
#polar{width:100%;display:block;border-radius:3px;background:#001503}
.stats{display:flex;border-top:1px solid var(--border);margin-top:6px}
.sb{flex:1;text-align:center;padding:8px 2px;border-right:1px solid var(--border)}
.sb:last-child{border-right:none}
.sv{font-size:clamp(18px,4.5vw,34px);font-weight:900;color:var(--bright);line-height:1.05}
.sl{font-size:10px;color:var(--mut);letter-spacing:.07em;margin-top:2px}
.sb.arm .sv{color:var(--alarm)}
#chart{width:100%;display:block;background:#000c02;margin-top:8px;height:64px;border-radius:3px}
#targets{font-size:11px;line-height:1.9;background:#000c02;border:1px dashed rgba(57,255,20,0.14);padding:7px;min-height:54px;max-height:110px;overflow-y:auto;white-space:pre;margin-top:8px;border-radius:3px}
.gps-coord{font-size:clamp(24px,6vw,44px);font-weight:900;color:var(--bright)}
.gps-meta{display:flex;gap:16px;margin-top:10px;flex-wrap:wrap;font-size:12px}
.gps-meta span{color:var(--bright);font-weight:700}
.cfg-lbl{font-size:10px;color:var(--mut);letter-spacing:.1em;text-transform:uppercase;margin-bottom:6px}
.cfg-row{display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin-bottom:14px}
input.fld{background:#000c02;border:1px solid rgba(57,255,20,.22);color:var(--bright);padding:6px 8px;font-family:inherit;font-size:13px;border-radius:2px;width:140px}
input.fld:focus{outline:none;border-color:var(--bright)}
.btn{background:transparent;border:1px solid rgba(57,255,20,.28);color:var(--bright);border-radius:2px;padding:6px 12px;cursor:pointer;font-family:inherit;font-size:12px;letter-spacing:.05em}
.btn:hover{background:rgba(57,255,20,.07)}
.baud-row{display:flex;gap:6px;flex-wrap:wrap}
#logPre{font-size:11px;line-height:1.7;background:#000c02;border:1px dashed rgba(57,255,20,.14);padding:8px;height:calc(100vh - 130px);overflow-y:auto;white-space:pre-wrap;border-radius:3px}
@keyframes alarmPulse{0%,100%{box-shadow:none}50%{box-shadow:0 0 22px 6px var(--alarm)}}
#polar.alarming{animation:alarmPulse .5s ease-in-out 4}
@keyframes acqFlash{0%,100%{opacity:1}50%{opacity:.3}}
.acq .gps-coord{animation:acqFlash 1.2s ease-in-out infinite}
@media(max-width:420px){.sv{font-size:18px}.hdr-title{font-size:.8em}#targets{font-size:10px}}
</style>
<script>
window.onerror=function(m,s,l){
  var d=document.createElement('div');
  d.style.cssText='position:fixed;bottom:50px;left:8px;right:8px;background:#1a0000;color:#ff6;border:1px solid #f44;padding:6px;font-size:11px;z-index:9999;border-radius:2px';
  d.textContent='ERR '+m+' @L'+l;document.body.appendChild(d);setTimeout(function(){d.remove();},8000);
};
</script>
</head>
<body>
<div class="hdr">
  <div class="hdr-title">RADARNODE &bull; <span id="nodeId">--</span></div>
  <div class="hdr-right">
    <div class="dot" id="dotGps"></div><span class="dot-lbl">GPS</span>
    <div class="dot" id="dotBle"></div><span class="dot-lbl">BLE</span>
    <div class="dot" id="dotMesh"></div><span class="dot-lbl">MESH</span>
    <div class="dot" id="dotAlarm"></div><span class="dot-lbl">ALARM</span>
    <button class="btn" id="dlCsv" style="padding:3px 7px;font-size:10px">CSV</button>
  </div>
</div>
<div id="alarmBar"></div>

<div class="panels">
  <!-- RADAR -->
  <div class="panel active" id="panel-dash">
    <div class="radar-wrap">
      <canvas id="polar"></canvas>
      <div class="stats">
        <div class="sb"><div class="sv" id="speed">0.00</div><div class="sl">SPEED m/s</div></div>
        <div class="sb"><div class="sv" id="dist">0.00</div><div class="sl">DIST m</div></div>
        <div class="sb"><div class="sv" id="angle">0.0</div><div class="sl">ANGLE &deg;</div></div>
        <div class="sb" id="dirBlock"><div class="sv" id="dirVal">&mdash;</div><div class="sl" id="dirLbl">DIR</div></div>
      </div>
      <canvas id="chart"></canvas>
      <pre id="targets">waiting for radar...</pre>
    </div>
  </div>

  <!-- GPS -->
  <div class="panel" id="panel-gps">
    <div class="card" id="gpsCard">
      <div class="gps-coord" id="gpsLat">--</div>
      <div style="font-size:10px;color:var(--mut);letter-spacing:.1em;margin-bottom:8px">LATITUDE</div>
      <div class="gps-coord" id="gpsLon">--</div>
      <div style="font-size:10px;color:var(--mut);letter-spacing:.1em;margin-bottom:10px">LONGITUDE</div>
      <div class="gps-meta">
        <div>FIX <span id="gpsFix">SEARCHING</span></div>
        <div>SATS <span id="gpsSats">--</span></div>
        <div>UTC <span id="gpsTime">--</span></div>
        <div>IP <span id="ip">--</span></div>
      </div>
    </div>
    <div class="card">
      <div class="cfg-lbl">Diagnostics</div>
      <pre id="diagPre" style="font-size:11px;max-height:200px;overflow:auto;white-space:pre-wrap">loading...</pre>
    </div>
  </div>

  <!-- LOG -->
  <div class="panel" id="panel-log">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
      <span style="font-size:10px;color:var(--mut);letter-spacing:.1em">LIVE EVENT LOG</span>
      <button class="btn" onclick="clearLog()" style="padding:3px 8px;font-size:10px">CLEAR</button>
    </div>
    <pre id="logPre">connecting...</pre>
  </div>

  <!-- CFG -->
  <div class="panel" id="panel-cfg">
    <div class="card">
      <div class="cfg-lbl">Network</div>
      <div class="cfg-row">
        <label style="font-size:10px;color:var(--mut)">SSID<br><input class="fld" id="ssid" placeholder="AP mode if empty"></label>
        <label style="font-size:10px;color:var(--mut)">PASSWORD<br><input class="fld" id="wpass" type="password"></label>
        <button class="btn" id="saveNet" style="margin-top:16px">SAVE</button>
      </div>
      <div class="cfg-lbl">Distance Calibration</div>
      <div class="cfg-row">
        <label style="font-size:10px;color:var(--mut)">SCALE m/unit<br><input class="fld" id="kdist" type="number" step="0.00001" value="0.00222"></label>
        <button class="btn" id="saveK" style="margin-top:16px">SAVE</button>
      </div>
      <div class="cfg-lbl">Alarm Thresholds &mdash; mesh send when BOTH met</div>
      <div class="cfg-row">
        <label style="font-size:10px;color:var(--mut)">DIST &le; (m)<br><input class="fld" id="alDist" type="number" step="0.5" min="0" max="100" value="20" style="width:110px"></label>
        <label style="font-size:10px;color:var(--mut)">SPEED &ge; (m/s)<br><input class="fld" id="alSpd" type="number" step="0.1" min="0" max="50" value="1.0" style="width:110px"></label>
        <button class="btn" id="saveThreshBtn" style="margin-top:16px">SAVE</button>
      </div>
      <div class="cfg-lbl">UART Baud</div>
      <div class="baud-row" style="margin-bottom:14px">
        <button class="btn baud" data-baud="115200">115200</button>
        <button class="btn baud" data-baud="57600">57600</button>
        <button class="btn baud" data-baud="38400">38400</button>
        <button class="btn baud" data-baud="19200">19200</button>
        <button class="btn baud" data-baud="9600">9600</button>
      </div>
      <div class="cfg-lbl">BLE Radar Connect</div>
      <div class="cfg-row">
        <button class="btn" id="scanBtn">SCAN</button>
        <button class="btn" id="bleDisBtn">DISCONNECT</button>
      </div>
      <select id="bleList" class="fld" style="width:100%;max-width:340px;margin-bottom:6px"></select><br>
      <button class="btn" id="bleConnBtn">CONNECT</button>
      <div style="font-size:11px;color:var(--mut);margin-top:6px" id="bleStatus">not connected</div>
    </div>
  </div>
</div>

<nav class="nav">
  <button class="nav-btn active" data-tab="dash" onclick="switchTab(this)">RADAR</button>
  <button class="nav-btn" data-tab="gps"  onclick="switchTab(this)">GPS</button>
  <button class="nav-btn" data-tab="log"  onclick="switchTab(this)">LOG</button>
  <button class="nav-btn" data-tab="cfg"  onclick="switchTab(this)">CFG</button>
</nav>

<script>
function switchTab(btn){
  document.querySelectorAll('.nav-btn').forEach(function(b){b.classList.remove('active');});
  btn.classList.add('active');
  document.querySelectorAll('.panel').forEach(function(p){p.classList.remove('active');});
  document.getElementById('panel-'+btn.dataset.tab).classList.add('active');
  if(btn.dataset.tab==='gps'){pollInfo();pollDiag();}
  if(btn.dataset.tab==='dash'){sizeCanvases();}
}
document.getElementById('dlCsv').addEventListener('click',function(){window.location.href='/api/log.csv';});
function pollInfo(){
  fetch('/api/info').then(function(r){return r.json();}).then(function(j){
    document.getElementById('ip').textContent=j.ip||'';
    document.getElementById('nodeId').textContent=j.node||'--';
    if(j.kdist!=null){var el=document.getElementById('kdist');if(el)el.value=(+j.kdist).toFixed(5);}
    if(j.alarm_dist!=null){var ed=document.getElementById('alDist');if(ed)ed.value=(+j.alarm_dist).toFixed(1);}
    if(j.alarm_spd!=null){var es=document.getElementById('alSpd');if(es)es.value=(+j.alarm_spd).toFixed(1);}
    var gps=j.gps||{};
    var dg=document.getElementById('dotGps');
    if(gps.valid){dg.classList.add('on');}else{dg.classList.remove('on');}
    document.getElementById('gpsLat').textContent=gps.valid?(+gps.lat).toFixed(6):'--';
    document.getElementById('gpsLon').textContent=gps.valid?(+gps.lon).toFixed(6):'--';
    document.getElementById('gpsFix').textContent=gps.valid?'LOCKED':'SEARCHING';
    document.getElementById('gpsSats').textContent=(gps.sats!=null&&gps.sats>=0)?gps.sats:'--';
    document.getElementById('gpsTime').textContent=j.timestamp||'--';
    var gc=document.getElementById('gpsCard');
    if(gps.valid)gc.classList.remove('acq');else gc.classList.add('acq');
  }).catch(function(){});
}
pollInfo();setInterval(pollInfo,5000);
function pollDiag(){
  fetch('/api/diag').then(function(r){return r.text();}).then(function(t){
    document.getElementById('diagPre').textContent=t;
  }).catch(function(){});
}
document.getElementById('saveNet').addEventListener('click',function(){
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ssid:document.getElementById('ssid').value,pass:document.getElementById('wpass').value})})
    .then(function(){alert('saved \u2014 reboot to connect');});
});
document.getElementById('saveK').addEventListener('click',function(){
  var kd=parseFloat(document.getElementById('kdist').value);
  if(!isFinite(kd)||kd<=0){alert('invalid');return;}
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kdist:kd})})
    .then(function(){alert('scale saved');});
});
document.getElementById('saveThreshBtn').addEventListener('click',function(){
  var d=parseFloat(document.getElementById('alDist').value);
  var s=parseFloat(document.getElementById('alSpd').value);
  if(!isFinite(d)||d<0||!isFinite(s)||s<0){alert('invalid');return;}
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({alarm_dist:d,alarm_spd:s})})
    .then(function(r){return r.json();}).then(function(j){alert(j.ok?'saved':'error');});
});
document.querySelectorAll('.baud').forEach(function(b){
  b.addEventListener('click',function(){
    fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({baud:parseInt(b.dataset.baud,10)})});
  });
});
document.getElementById('scanBtn').addEventListener('click',function(){
  var list=document.getElementById('bleList'),st=document.getElementById('bleStatus');
  list.innerHTML='';st.textContent='SCANNING...';
  fetch('/api/ble/scan').then(function(r){return r.json();}).then(function(j){
    j.devices.sort(function(a,b){return b.rssi-a.rssi;}).forEach(function(d){
      var o=document.createElement('option');
      o.value=d.addr;o.textContent=(d.name||'(no name)')+' ['+d.addr+'] '+d.rssi+'dBm';
      list.appendChild(o);
    });
    st.textContent='found '+j.devices.length;
  });
});
document.getElementById('bleConnBtn').addEventListener('click',function(){
  var addr=document.getElementById('bleList').value;if(!addr)return;
  var st=document.getElementById('bleStatus');st.textContent='CONNECTING...';
  fetch('/api/ble/connect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({addr:addr})})
    .then(function(r){return r.json();})
    .then(function(j){
      st.textContent=j.ok?'CONNECTED '+addr:'FAILED';
      document.getElementById('dotBle').classList.toggle('on',j.ok);
    });
});
document.getElementById('bleDisBtn').addEventListener('click',function(){
  fetch('/api/ble/disconnect',{method:'POST'}).then(function(){
    document.getElementById('bleStatus').textContent='DISCONNECTED';
    document.getElementById('dotBle').classList.remove('on');
  });
});
// ── Polar ──────────────────────────────────────────────────────────────────────
var pc=document.getElementById('polar'),pctx=pc.getContext('2d');
var drawTargets=[],lastPolar={angle:0,dist:0},MAXD=100,HFOV=10;
function pt(dist,ang,cx,cy,r){
  var rr=(Math.max(0,Math.min(MAXD,dist))/MAXD)*r,rad=ang*Math.PI/180;
  return [cx+rr*Math.sin(rad),cy-rr*Math.cos(rad)];
}
function drawPolar(){
  var W=pc.width,H=pc.height;
  pctx.clearRect(0,0,W,H);
  var cx=W/2,cy=Math.round(H*.92),r=Math.min(W*.46,H*.9);
  pctx.strokeStyle='rgba(57,255,20,.11)';pctx.lineWidth=1;
  pctx.fillStyle='rgba(57,255,20,.55)';pctx.font='bold 10px monospace';
  [25,50,75,100].forEach(function(m){
    pctx.beginPath();var first=true;
    for(var a=-HFOV;a<=HFOV;a+=0.5){var p=pt(m,a,cx,cy,r);if(first){pctx.moveTo(p[0],p[1]);first=false;}else pctx.lineTo(p[0],p[1]);}
    pctx.stroke();
    var lp=pt(m,HFOV,cx,cy,r);pctx.fillText(m+'m',lp[0]+3,lp[1]);
  });
  pctx.strokeStyle='rgba(57,255,20,.25)';pctx.lineWidth=1;
  [-HFOV,0,HFOV].forEach(function(a){var p=pt(MAXD,a,cx,cy,r);pctx.beginPath();pctx.moveTo(cx,cy);pctx.lineTo(p[0],p[1]);pctx.stroke();});
  pctx.fillStyle='rgba(57,255,20,.35)';pctx.beginPath();pctx.arc(cx,cy,4,0,Math.PI*2);pctx.fill();
  if(drawTargets.length>1){
    pctx.fillStyle='rgba(57,255,20,.55)';
    drawTargets.slice(1).forEach(function(t){var p=pt(t.distance_m||0,t.angle_deg||0,cx,cy,r);pctx.beginPath();pctx.arc(p[0],p[1],5,0,Math.PI*2);pctx.fill();});
  }
  var mp=pt(lastPolar.dist||0,lastPolar.angle||0,cx,cy,r);
  pctx.shadowColor='rgba(57,255,20,.7)';pctx.shadowBlur=18;
  pctx.fillStyle='#39ff14';pctx.beginPath();pctx.arc(mp[0],mp[1],9,0,Math.PI*2);pctx.fill();
  pctx.shadowBlur=0;
}
// ── Chart ──────────────────────────────────────────────────────────────────────
var cc=document.getElementById('chart'),cctx=cc.getContext('2d'),xs=[],ys=[];
function drawChart(){
  var W=cc.width,H=cc.height;if(!W||!H)return;
  cctx.clearRect(0,0,W,H);
  cctx.strokeStyle='rgba(57,255,20,.14)';cctx.lineWidth=1;
  cctx.beginPath();cctx.moveTo(26,3);cctx.lineTo(26,H-12);cctx.lineTo(W-3,H-12);cctx.stroke();
  if(xs.length<2)return;
  var xmin=xs[0],xmax=xs[xs.length-1],ymin=Math.min.apply(null,ys),ymax=Math.max.apply(null,ys);
  if(ymin===ymax){ymin-=.5;ymax+=.5;}
  function X(t){return 26+(W-29)*((t-xmin)/(xmax-xmin));}
  function Y(v){return (H-12)-(H-16)*((v-ymin)/(ymax-ymin));}
  cctx.strokeStyle='rgba(57,255,20,.85)';cctx.lineWidth=2;
  cctx.beginPath();
  for(var i=0;i<xs.length;i++){var x=X(xs[i]),y=Y(ys[i]);if(i===0)cctx.moveTo(x,y);else cctx.lineTo(x,y);}
  cctx.stroke();
  cctx.fillStyle='rgba(57,255,20,.45)';cctx.font='9px monospace';
  cctx.fillText(ymax.toFixed(1),1,10);cctx.fillText(ymin.toFixed(1),1,H-13);
}
function updateTargetList(arr){
  document.getElementById('targets').textContent=arr.slice(0,5).map(function(t,i){
    return (i+1)+'. '+((+t.distance_m)||0).toFixed(1)+'m  '+((+t.speed_mps)||0).toFixed(1)+'m/s  '+((+t.angle_deg)||0).toFixed(1)+'\u00b0  '+(t.direction>0?'\u25b2 APPROACH':'\u25bc RECEDE')+(t.alarm?'  \u26a0':'');
  }).join('\n')||'no targets';
}
function sizeCanvases(){
  var wrap=document.getElementById('panel-dash');
  var w=Math.min(wrap.clientWidth-20,500);
  if(w<100)return;
  pc.width=w;pc.height=Math.round(w*.78);
  cc.width=w;cc.height=64;
  drawPolar();drawChart();
}
window.addEventListener('resize',sizeCanvases);
// ── Radar WS ──────────────────────────────────────────────────────────────────
var ws;
function connectWS(){
  var proto=(location.protocol==='https:')?'wss':'ws';
  ws=new WebSocket(proto+'://'+location.host+'/ws');
  ws.onmessage=function(ev){
    try{
      var d=JSON.parse(ev.data);
      var spd=('speed_mps' in d)?(+d.speed_mps):null;
      var dst=('distance_m' in d)?(+d.distance_m):null;
      var ang=('angle_deg'  in d)?(+d.angle_deg):null;
      if(spd!==null)document.getElementById('speed').textContent=spd.toFixed(2);
      if(dst!==null)document.getElementById('dist').textContent=dst.toFixed(2);
      if(ang!==null)document.getElementById('angle').textContent=ang.toFixed(1);
      var alarming=d.alarm===true;
      document.getElementById('dirVal').textContent=d.direction>0?'\u25b2':(d.direction<0?'\u25bc':'\u25a0');
      document.getElementById('dirLbl').textContent=d.direction>0?'APPROACH':(d.direction<0?'RECEDE':'---');
      var db=document.getElementById('dirBlock');
      var da=document.getElementById('dotAlarm');
      var ab=document.getElementById('alarmBar');
      var polar=document.getElementById('polar');
      if(alarming){db.classList.add('arm');da.classList.add('alarm');ab.classList.add('active');polar.classList.add('alarming');}
      else{db.classList.remove('arm');da.classList.remove('alarm');ab.classList.remove('active');polar.classList.remove('alarming');}
      if(d.targets&&d.targets.length){
        drawTargets=d.targets;updateTargetList(drawTargets);
        var prim=drawTargets.slice().sort(function(a,b){return(a.distance_m||999)-(b.distance_m||999);})[0];
        if(prim){if(typeof prim.distance_m==='number')lastPolar.dist=prim.distance_m;if(typeof prim.angle_deg==='number')lastPolar.angle=prim.angle_deg;}
      }else{if(dst!==null)lastPolar.dist=dst;if(ang!==null)lastPolar.angle=ang;}
      var val=spd!==null?spd:(dst!==null?dst:0);
      xs.push(performance.now()/1000);ys.push(val);
      if(xs.length>300){xs.shift();ys.shift();}
      drawPolar();drawChart();
    }catch(e){}
  };
  ws.onclose=function(){setTimeout(connectWS,1500);};
}
connectWS();
// ── Log WS ────────────────────────────────────────────────────────────────────
var logSocket;
function connectLogWS(){
  var proto=(location.protocol==='https:')?'wss':'ws';
  logSocket=new WebSocket(proto+'://'+location.host+'/log');
  logSocket.onopen=function(){var pre=document.getElementById('logPre');if(pre.textContent==='connecting...')pre.textContent='';};
  logSocket.onmessage=function(ev){
    var pre=document.getElementById('logPre');
    pre.textContent+=ev.data+'\n';
    var lines=pre.textContent.split('\n');
    if(lines.length>300)pre.textContent=lines.slice(lines.length-300).join('\n');
    if(ev.data.indexOf('[MESH')>=0){var dm=document.getElementById('dotMesh');dm.classList.add('on');setTimeout(function(){dm.classList.remove('on');},700);}
    pre.scrollTop=pre.scrollHeight;
  };
  logSocket.onclose=function(){setTimeout(connectLogWS,1500);};
}
connectLogWS();
function clearLog(){document.getElementById('logPre').textContent='';}
sizeCanvases();
</script>
</body>
</html>
)HTML";

// ── BLE notify handler ────────────────────────────────────────────────────────
static void bleNotifyHandler(NimBLERemoteCharacteristic *c, uint8_t *data, size_t len, bool isNotify) {
    lastRssi = bleClient ? bleClient->getRssi() : 0;
    String line; line.reserve(len);
    bool hasNL = false;
    for (size_t i = 0; i < len; i++) { if (data[i]=='\n') hasNL=true; line += (char)data[i]; }
    if (hasNL) {
        RadarSample s;
        if (parseAsciiLine(line, s) && withinRadarSpec(s)) {
            s.t_ms = millis(); latestSample = s; broadcastRadarSample(); return;
        }
    }
    RadarSample s;
    if (decodeFrame(data, len, s) && withinRadarSpec(s)) {
        s.t_ms = millis(); latestSample = s; broadcastRadarSample();
    } else {
        latestSample.rawHex = String((const char *)data).substring(0, len);
        latestSample.t_ms = millis(); broadcastRadarSample();
    }
}

static bool subscribeFirstNotifyChar(NimBLEClient *cl) {
    std::vector<NimBLERemoteService*> svcs = cl->getServices(true);
    for (auto *svc : svcs) {
        std::vector<NimBLERemoteCharacteristic*> chars = svc->getCharacteristics(true);
        for (auto *ch : chars) {
            if (ch->canNotify()) {
                notifyChar = ch;
                notifyChar->subscribe(true, bleNotifyHandler, true);
                return true;
            }
        }
    }
    return false;
}

static std::vector<BLEScanResult> doBleScan(uint32_t ms) {
    std::vector<BLEScanResult> out;
    if (xSemaphoreTake(bleScanMutex, pdMS_TO_TICKS(200)) != pdTRUE) return out;
    NimBLEScan *scan = NimBLEDevice::getScan();
    scan->setActiveScan(true);
    scan->setDuplicateFilter(true);
    scan->setInterval(45);
    scan->setWindow(30);
    scan->start(ms / 1000, false);
    NimBLEScanResults results = scan->getResults();
    for (int i = 0; i < results.getCount(); i++) {
        const NimBLEAdvertisedDevice *adv = results.getDevice(i);
        BLEScanResult r;
        r.addr = adv->getAddress().toString().c_str();
        r.name = adv->getName().length() ? adv->getName().c_str() : "";
        r.rssi = adv->getRSSI();
        out.push_back(r);
    }
    scan->clearResults();
    xSemaphoreGive(bleScanMutex);
    return out;
}

static bool connectBLE(const String &addr) {
    if (bleClient && bleClient->isConnected()) bleClient->disconnect();
    if (!bleClient) bleClient = NimBLEDevice::createClient();
    // BLE_ADDR_PUBLIC = 0 in NimBLE v2.x
    NimBLEAddress bleAddr(std::string(addr.c_str()), 0);
    if (!bleClient->connect(bleAddr)) return false;
    if (!subscribeFirstNotifyChar(bleClient)) { bleClient->disconnect(); return false; }
    lastBleAddr = addr;
    prefs.putString("ble_addr", lastBleAddr);
    return true;
}

static void disconnectBLE() {
    if (notifyChar) { notifyChar->unsubscribe(); notifyChar = nullptr; }
    if (bleClient && bleClient->isConnected()) bleClient->disconnect();
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────
static void handleRoot(AsyncWebServerRequest *req) {
    req->send(200, "text/html", INDEX_HTML);
}

static void handleInfo(AsyncWebServerRequest *req) {
    DynamicJsonDocument doc(512);
    doc["ip"]         = WiFi.softAPIP().toString();
    doc["node"]       = getNodeId();
    doc["kdist"]      = kdist;
    doc["alarm_dist"] = alarmDistM;
    doc["alarm_spd"]  = alarmSpeedMps;
    doc["timestamp"]  = getFormattedTimestamp();
    JsonObject gpsObj = doc.createNestedObject("gps");
    gpsObj["valid"] = gpsValid;
    gpsObj["sats"]  = gps.satellites.isValid() ? (int)gps.satellites.value() : -1;
    if (gpsValid) {
        gpsObj["lat"] = gpsLat;
        gpsObj["lon"] = gpsLon;
    }
    String s; serializeJson(doc, s);
    req->send(200, "application/json", s);
}

static void handleStatus(AsyncWebServerRequest *req) {
    DynamicJsonDocument doc(512);
    doc["t"]         = latestSample.t_ms;
    doc["alarm"]     = latestSample.alarm;
    if (!isnan(latestSample.distance_m)) doc["distance_m"] = latestSample.distance_m;
    if (!isnan(latestSample.speed_mps))  doc["speed_mps"]  = latestSample.speed_mps;
    if (!isnan(latestSample.angle_deg))  doc["angle_deg"]  = latestSample.angle_deg;
    doc["direction"] = latestSample.direction;
    String s; serializeJson(doc, s);
    req->send(200, "application/json", s);
}

static void handleDiag(AsyncWebServerRequest *req) {
    req->send(200, "text/plain", getDiagnostics());
}

static void handleLogCsv(AsyncWebServerRequest *req) {
    String csv = "t_ms,distance_m,speed_mps,angle_deg,direction,alarm\n";
    size_t count = radarLogWrapped ? 4096 : radarLogHead;
    size_t start = radarLogWrapped ? radarLogHead : 0;
    for (size_t i = 0; i < count; i++) {
        size_t idx = (start + i) % 4096;
        const RadarLogRow &r = radarLog[idx];
        csv += String(r.t_ms) + "," + String(isnan(r.d)?0.0f:r.d,3) + ","
             + String(isnan(r.v)?0.0f:r.v,3) + "," + String(isnan(r.a)?0.0f:r.a,3)
             + "," + String(r.dir) + "," + (r.alarm?"1":"0") + "\n";
    }
    AsyncWebServerResponse *resp = req->beginResponse(200, "text/csv", csv);
    resp->addHeader("Content-Disposition", "attachment; filename=radarnode_log.csv");
    req->send(resp);
}

static void handleConfig(AsyncWebServerRequest *req, uint8_t *data, size_t len, size_t, size_t) {
    DynamicJsonDocument doc(512);
    if (deserializeJson(doc, data, len)) { req->send(400, "application/json", "{\"error\":\"bad json\"}"); return; }
    if (doc["ssid"].is<const char*>()) prefs.putString("apSsid", (const char*)doc["ssid"]);
    if (doc["pass"].is<const char*>()) prefs.putString("apPass", (const char*)doc["pass"]);
    if (doc["kdist"].is<float>()) {
        kdist = (float)doc["kdist"];
        prefs.putFloat("kdist", kdist);
    }
    if (doc["baud"].is<int>()) {
        RadarSerial.updateBaudRate((int)doc["baud"]);
        Serial.printf("[RADAR] Baud forced to %d\n", (int)doc["baud"]);
    }
    if (doc["alarm_dist"].is<float>()) {
        alarmDistM = (float)doc["alarm_dist"];
        prefs.putFloat("alarmDist", alarmDistM);
        Serial.printf("[CFG] alarmDist=%.1fm\n", alarmDistM);
    }
    if (doc["alarm_spd"].is<float>()) {
        alarmSpeedMps = (float)doc["alarm_spd"];
        prefs.putFloat("alarmSpd", alarmSpeedMps);
        Serial.printf("[CFG] alarmSpd=%.1fm/s\n", alarmSpeedMps);
    }
    req->send(200, "application/json", "{\"ok\":true}");
}

static void handleBleScan(AsyncWebServerRequest *req) {
    auto list = doBleScan(4000);
    DynamicJsonDocument doc(2048);
    JsonArray arr = doc.createNestedArray("devices");
    for (auto &d : list) {
        JsonObject o = arr.createNestedObject();
        o["addr"] = d.addr; o["name"] = d.name; o["rssi"] = d.rssi;
    }
    String s; serializeJson(doc, s);
    req->send(200, "application/json", s);
}

static void handleBleConnect(AsyncWebServerRequest *req, uint8_t *data, size_t len, size_t, size_t) {
    DynamicJsonDocument doc(512);
    if (deserializeJson(doc, data, len)) { req->send(400, "application/json", "{\"error\":\"bad json\"}"); return; }
    String addr = doc["addr"] | "";
    DynamicJsonDocument res(256);
    if (addr.length() && connectBLE(addr)) {
        res["ok"] = true; res["addr"] = addr;
    } else {
        res["ok"] = false; res["error"] = "connect failed";
    }
    String s; serializeJson(res, s);
    req->send(200, "application/json", s);
}

static void handleBleDisconnect(AsyncWebServerRequest *req) {
    disconnectBLE();
    req->send(200, "application/json", "{\"ok\":true}");
}

static void handleBleStatus(AsyncWebServerRequest *req) {
    DynamicJsonDocument doc(512);
    bool connected = bleClient && bleClient->isConnected();
    doc["connected"] = connected;
    if (connected) { doc["addr"] = lastBleAddr; doc["rssi"] = lastRssi; }
    String s; serializeJson(doc, s);
    req->send(200, "application/json", s);
}

// ── WebSocket handlers ─────────────────────────────────────────────────────────
static void onWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
                      AwsEventType type, void *arg, uint8_t *data, size_t len) {
    if (type == WS_EVT_CONNECT) broadcastRadarSample();
}

static void onLogWsEvent(AsyncWebSocket *srv, AsyncWebSocketClient *client,
                         AwsEventType type, void *arg, uint8_t *data, size_t len) {
    if (type == WS_EVT_CONNECT) {
        for (auto &l : logBuffer) client->text(l);
    }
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
        Serial.printf("[SYNC] Replied to TIME_SYNC_REQ from %s\n", senderId.c_str());

    } else if (cmd.startsWith("TIME_SYNC_RESP:")) {
        // TIME_SYNC_RESP:<epoch>:<subsec>:<micros>:<prop>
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
                if (meshBuf.length() > 5 && meshBuf.length() < 512) {
                    processMeshMessage(meshBuf);
                }
                meshBuf = "";
            } else {
                meshBuf += c;
                if (meshBuf.length() > 512) meshBuf = "";
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

// ── initializeNetwork ─────────────────────────────────────────────────────────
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

    // BLE init (for optional BLE radar connect mode)
    NimBLEDevice::init("RADARNODE");
    NimBLEDevice::setPower(ESP_PWR_LVL_P9);
    bleScanMutex = xSemaphoreCreateMutexStatic(&bleScanMutexBuf);

    startWebServer();
}

// ── startWebServer ─────────────────────────────────────────────────────────────
void startWebServer() {
    radarWs.onEvent(onWsEvent);
    server.addHandler(&radarWs);
    logWs.onEvent(onLogWsEvent);
    server.addHandler(&logWs);

    server.on("/",               HTTP_GET,  handleRoot);
    server.on("/api/info",       HTTP_GET,  handleInfo);
    server.on("/api/status",     HTTP_GET,  handleStatus);
    server.on("/api/diag",       HTTP_GET,  handleDiag);
    server.on("/api/log.csv",    HTTP_GET,  handleLogCsv);
    server.on("/api/ble/scan",   HTTP_GET,  handleBleScan);
    server.on("/api/ble/status", HTTP_GET,  handleBleStatus);
    server.on("/api/ble/disconnect", HTTP_POST,
        [](AsyncWebServerRequest *r) { handleBleDisconnect(r); });
    server.on("/api/config",     HTTP_POST,
        [](AsyncWebServerRequest *r){}, NULL, handleConfig);
    server.on("/api/ble/connect", HTTP_POST,
        [](AsyncWebServerRequest *r){}, NULL, handleBleConnect);

    DefaultHeaders::Instance().addHeader("Access-Control-Allow-Origin", "*");
    server.begin();
    Serial.println("[NET] HTTP server started — http://192.168.4.1/");
}
