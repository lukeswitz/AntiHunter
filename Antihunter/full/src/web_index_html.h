// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <pgmspace.h>

static const char INDEX_HTML[] PROGMEM = R"HTML(
<!doctype html>
<html data-theme="dark" data-palette="paper">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>AntiHunter</title>
    <style>
      :root{--t:0.2s;--blur:12px}
      [data-theme="light"]{--bg:linear-gradient(135deg,#edf1f6 0%,#e2e8ef 100%);--surf:rgba(255,255,255,0.9);--surf-hover:rgba(255,255,255,0.95);--bord:rgba(0,0,0,0.08);--bord-focus:rgba(72,136,204,0.35);--txt:#1a2030;--mut:#6878a0;--acc:#4080c8;--acch:#3068a8;--accbg:rgba(64,128,200,0.07);--succ:#4080c8;--warn:#9a7a2e;--dang:#c0392f;--shad:0 8px 32px rgba(0,0,0,0.06);--shad-hover:0 12px 48px rgba(0,0,0,0.1);--glow:0 0 20px rgba(64,128,200,0.12);--backdrop:blur(12px) saturate(180%);--c-ble:#2563eb;--c-ble-bg:rgba(37,99,235,0.08);--c-wifi:#15803d;--c-wifi-bg:rgba(21,128,61,0.08);--c-rand:#6878a0;--c-known:#4080c8;--c-away:#a07830;--c-away-bg:rgba(160,120,48,0.07);--c-ap:#4080c8;--c-alert:#a07830;--c-alert-bg:rgba(160,120,48,0.05);--c-ok:#4080c8;--c-err:#a05848;--c-err-bg:rgba(160,88,72,0.05);--csi-hit:#7a45cf;--csi-hit-bg:rgba(122,69,207,0.07);--dang-glow:rgba(184,96,80,0.2);--sent-alert-bg:linear-gradient(90deg,rgba(139,92,246,.20),rgba(168,85,247,.10));--sent-alert-bord:rgba(139,92,246,.45);--sent-head-bg:linear-gradient(135deg,rgba(139,92,246,.18),rgba(168,85,247,.08))}
      [data-theme="dark"]{--bg:linear-gradient(135deg,#0a0e16 0%,#0e1420 100%);--surf:#131a28;--surf-hover:#1a2333;--bord:#2a3550;--bord-focus:rgba(76,141,255,0.5);--txt:#eaf0fa;--mut:#8a97ad;--acc:#4c8dff;--acch:#6ba5ff;--accbg:rgba(76,141,255,0.1);--succ:#60a0e0;--warn:#c09040;--dang:#b9e83c;--shad:0 8px 28px rgba(0,0,0,0.55),0 0 0 1px rgba(255,255,255,0.06),inset 0 1px 0 rgba(255,255,255,0.05);--shad-hover:0 16px 48px rgba(0,0,0,0.7),0 0 0 1px rgba(255,255,255,0.14),inset 0 1px 0 rgba(255,255,255,0.08);--glow:0 0 24px rgba(76,141,255,0.18),0 0 48px rgba(76,141,255,0.06);--backdrop:blur(16px) saturate(180%);--c-ble:#4c8dff;--c-ble-bg:rgba(76,141,255,0.12);--c-wifi:#34c77b;--c-wifi-bg:rgba(52,199,123,0.1);--c-rand:#6878a0;--c-known:#60a0e0;--c-away:#c09040;--c-away-bg:rgba(192,144,64,0.08);--c-ap:#60a0e0;--c-alert:#c09040;--c-alert-bg:rgba(192,144,64,0.06);--c-ok:#60a0e0;--c-err:#a2c95a;--c-err-bg:rgba(162,201,90,0.08);--csi-hit:#b98cf5;--csi-hit-bg:rgba(185,140,245,0.12);--dang-glow:rgba(185,232,60,0.22);--sent-alert-bg:linear-gradient(90deg,rgba(139,92,246,.20),rgba(168,85,247,.10));--sent-alert-bord:rgba(139,92,246,.45);--sent-head-bg:linear-gradient(135deg,rgba(139,92,246,.18),rgba(168,85,247,.08))}
      [data-theme="dark"][data-palette="paper"]{--bg:#121211;--surf:#1b1b19;--surf-hover:#242421;--bord:#34342f;--bord-focus:rgba(203,230,66,0.45);--txt:#ededE8;--mut:#a9a9a2;--acc:#cbe642;--acch:#d8ef6a;--accbg:rgba(203,230,66,0.10);--succ:#cbe642;--warn:#e6a85a;--shad:0 1px 0 rgba(0,0,0,0.35);--shad-hover:0 4px 14px rgba(0,0,0,0.45);--glow:0 0 0 transparent;--backdrop:none;--c-known:#a9a9a2;--c-ap:#a9a9a2;--c-ok:#cbe642;--tgt:#cbe642;--tgtbg:rgba(203,230,66,0.10)}
      [data-theme="dark"][data-palette="paper"] .btn.primary,[data-theme="dark"][data-palette="paper"] .chip-row .chip.active,[data-theme="dark"][data-palette="paper"] input[type="checkbox"]:checked::after,[data-theme="dark"][data-palette="paper"] .res-badge.target,[data-theme="dark"][data-palette="paper"] .res-badge.known,[data-theme="dark"][data-palette="paper"] .res-badge.muted,[data-theme="dark"][data-palette="paper"] .res-cta{color:#0b0b0b}
      *{box-sizing:border-box;margin:0;padding:0}
      body{background:var(--bg);background-attachment:scroll;color:var(--txt);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.6;transition:background var(--t),color var(--t);min-height:100vh}
      .header{padding:16px 18px;border-bottom:1px solid var(--bord);background:var(--surf);display:flex;flex-direction:column;gap:13px;box-shadow:var(--shad);position:sticky;top:0;z-index:100}
      .header h1{flex-shrink:0;margin:0;font-size:19px;white-space:nowrap;display:inline-flex;align-items:center;gap:6px}
      .header-bar{display:flex;align-items:center;gap:12px}
      .header-right{display:flex;align-items:center;gap:8px;margin-left:auto;flex-shrink:1;min-width:0;flex-wrap:wrap;justify-content:flex-end;row-gap:8px}
      .page-tabs{flex:0 0 auto;min-width:0;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none}
      .page-tabs::-webkit-scrollbar{display:none}
      .header-right .theme-toggle{margin-left:0}
      h1{font-size:20px;font-weight:700;flex-shrink:0;letter-spacing:-0.02em;color:var(--txt)}
      .header h1 b{color:var(--acc);font-weight:700}
      h3{margin:0 0 18px;font-size:16px;font-weight:600;letter-spacing:-0.01em;color:var(--txt)}
      .container{max-width:1400px;margin:0 auto;padding:28px}
      .card{background:var(--surf);backdrop-filter:var(--backdrop);-webkit-backdrop-filter:var(--backdrop);border:1px solid var(--bord);border-radius:12px;padding:24px;margin-bottom:24px;box-shadow:var(--shad);transition:all 0.3s cubic-bezier(0.4,0,0.2,1);position:relative;overflow:hidden}
      .card::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent 0%,var(--acc) 50%,transparent 100%);opacity:0;transition:opacity 0.3s}
      .card:hover{box-shadow:var(--shad-hover);border-color:var(--bord-focus);transform:translateY(-2px)}
      .card:hover::before{opacity:0.6}
      label{display:block;margin:10px 0 8px;color:var(--mut);font-size:13px;font-weight:600;letter-spacing:0.01em;text-transform:uppercase}
      input,select,textarea{width:100%;background-color:var(--surf);border:2px solid var(--bord);border-radius:8px;color:var(--txt);padding:12px 16px;font:inherit;font-size:14px;transition:border-color 0.2s,box-shadow 0.2s;box-shadow:inset 0 1px 3px rgba(0,0,0,0.05)}
      input:hover,select:hover,textarea:hover{border-color:var(--bord-focus)}
      input:focus,select:focus,textarea:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 4px var(--accbg),var(--glow);transform:translateY(-1px)}
      input::placeholder{color:var(--mut);opacity:0.6}
      .mnav{display:none}
      @media(max-width:720px){.mnav{display:block;flex:1 1 100%;min-height:44px;font-weight:600;color:var(--txt);border-color:var(--acc)}.set-wrap .set-nav{display:none}}
      select{cursor:pointer;appearance:none;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 12 12'%3E%3Cpath fill='%2394a3b8' d='M10.293 3.293L6 7.586 1.707 3.293A1 1 0 00.293 4.707l5 5a1 1 0 001.414 0l5-5a1 1 0 10-1.414-1.414z'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 12px center;padding-right:36px}
      [data-theme="dark"] select{background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 12 12'%3E%3Cpath fill='%234a90e2' d='M10.293 3.293L6 7.586 1.707 3.293A1 1 0 00.293 4.707l5 5a1 1 0 001.414 0l5-5a1 1 0 10-1.414-1.414z'/%3E%3C/svg%3E")}
      [data-theme="dark"][data-palette="paper"] select{background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 12 12'%3E%3Cpath fill='%23a9a9a2' d='M10.293 3.293L6 7.586 1.707 3.293A1 1 0 00.293 4.707l5 5a1 1 0 001.414 0l5-5a1 1 0 10-1.414-1.414z'/%3E%3C/svg%3E")}
      textarea{min-height:80px;resize:vertical;line-height:1.5}
      input[type="checkbox"]{width:20px;height:20px;padding:0;cursor:pointer;position:relative;appearance:none;-webkit-appearance:none;background:var(--bg);border:2px solid var(--acc);border-radius:4px;transition:all 0.2s;flex-shrink:0}
      input[type="checkbox"]:checked{background:var(--acc);border-color:var(--acc);box-shadow:var(--glow)}
      input[type="checkbox"]:checked::after{content:'✓';position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);color:#fff;font-size:14px;font-weight:bold}
      input[type="number"]{-moz-appearance:textfield}
      input[type="number"]::-webkit-outer-spin-button,input[type="number"]::-webkit-inner-spin-button{-webkit-appearance:none;margin:0}
      .btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:12px 20px;border-radius:8px;border:2px solid var(--bord);background:var(--surf);color:var(--txt);text-decoration:none;cursor:pointer;font-size:14px;font-weight:600;transition:all 0.2s cubic-bezier(0.4,0,0.2,1);position:relative;overflow:hidden;white-space:nowrap;line-height:normal}
      .btn::before{content:'';position:absolute;top:50%;left:50%;width:0;height:0;border-radius:50%;background:rgba(255,255,255,0.1);transform:translate(-50%,-50%);transition:width 0.4s,height 0.4s}
      .btn:hover::before{width:300px;height:300px}
      .btn:hover{transform:translateY(-2px);box-shadow:var(--shad-hover);border-color:var(--bord-focus)}
      .btn:active{transform:translateY(0)}
      .btn.primary{background:linear-gradient(135deg,var(--acc) 0%,var(--acch) 100%);border-color:var(--acc);color:#fff;box-shadow:var(--glow)}
      .btn.primary:hover{box-shadow:var(--glow),var(--shad-hover);filter:brightness(1.1)}
      .btn.alt{color:var(--acc);border-color:var(--acc);background:transparent}
      .btn.danger{background:transparent;border-color:var(--dang);color:var(--dang);box-shadow:none}
      .btn.danger:hover{background:var(--dang);color:#fff;box-shadow:none}
      .theme-toggle{width:48px;height:28px;background:var(--surf);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);border:2px solid var(--acc);border-radius:14px;cursor:pointer;position:relative;transition:all 0.3s;margin-left:auto;display:flex;align-items:center;justify-content:center;overflow:hidden;box-shadow:var(--glow)}
      .theme-toggle:hover{transform:scale(1.05);box-shadow:var(--glow),var(--shad)}
      .theme-toggle svg{width:18px;height:18px;position:absolute;transition:opacity 0.3s,transform 0.3s;stroke:var(--acc);fill:var(--acc)}
      .theme-toggle .sun{opacity:1;transform:rotate(0deg) scale(1)}
      .theme-toggle .moon{opacity:0;transform:rotate(90deg) scale(0);stroke:none}
      [data-theme="dark"] .theme-toggle .sun{opacity:0;transform:rotate(90deg) scale(0)}
      [data-theme="dark"] .theme-toggle .moon{opacity:1;transform:rotate(0deg) scale(1)}
      pre{background:rgba(0,0,0,0.3);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);border:1px solid var(--bord);border-radius:8px;padding:16px;font-size:12px;overflow-x:auto;font-family:monospace;line-height:1.6}
      hr{border:0;border-top:1px solid var(--bord);margin:20px 0}
      .chip-row{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}
      .chip-row .chip{padding:6px 12px;border:1px solid var(--bord);border-radius:999px;background:var(--surf);color:var(--mut);font-size:11px;font-weight:600;cursor:pointer;transition:all .15s;user-select:none}
      .chip-row .chip:hover{border-color:var(--acc);color:var(--txt)}
      .chip-row .chip.active{background:var(--acc);color:#fff;border-color:var(--acc);box-shadow:0 0 10px var(--accbg)}
      .psk-badge{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;border:1px solid var(--bord);font-size:11px;font-weight:700;letter-spacing:.03em}
      .psk-badge.set{color:var(--c-ok);border-color:var(--c-ok);background:var(--accbg)}
      .psk-badge.unset{color:var(--warn);border-color:var(--warn);background:var(--c-away-bg)}
      .psk-badge.tamper{color:var(--dang);border-color:var(--dang);background:var(--c-err-bg);animation:scanPulse 1.2s ease-in-out infinite}
      #toast{position:fixed;right:24px;bottom:24px;display:flex;flex-direction:column;gap:12px;z-index:9999}
      .ah-dlg{margin:auto;border:1px solid var(--bord);border-radius:12px;background:linear-gradient(var(--surf),var(--surf)),var(--bg);background-color:#fff;color:var(--txt);padding:22px;width:calc(100% - 32px);max-width:440px;box-shadow:var(--shad-hover)}
      .ah-dlg::backdrop{background:rgba(0,0,0,0.55)}
      .ah-dlg p{margin:0 0 20px;font-size:14px;line-height:1.55;white-space:pre-line}
      .ah-dlg-acts{display:flex;justify-content:flex-end;gap:10px}
      .btn:focus-visible,[role="button"]:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
      .status-item.sent-on::before{background:var(--acc)}
      .status-item.sent-paused{color:var(--mut)}
      .status-item.sent-paused::before{background:transparent;box-shadow:inset 0 0 0 1.5px var(--mut)}
      .sev.sev-clients{background:var(--c-wifi-bg);color:var(--c-wifi);border:1px solid var(--c-wifi)}
      .sev.sev-audit{background:var(--accbg);color:var(--acc);border:1px solid var(--acc)}
      .toast{background:var(--surf);backdrop-filter:var(--backdrop);-webkit-backdrop-filter:var(--backdrop);border:2px solid var(--bord);padding:14px 18px;border-radius:8px;box-shadow:var(--shad-hover);opacity:0;transform:translateY(12px);transition:opacity 0.3s,transform 0.3s;font-size:14px;min-width:280px}
      .toast.show{opacity:1;transform:none}
      .toast.success{border-color:var(--succ);box-shadow:0 0 24px rgba(96,160,224,0.2)}
      .toast.error{border-color:var(--dang);box-shadow:0 0 24px var(--dang-glow)}
      .toast.warning{border-color:var(--warn);box-shadow:0 0 24px rgba(192,144,64,0.2)}
      .status-bar{display:flex;gap:6px;align-items:center;flex-shrink:1;flex-wrap:wrap;justify-content:flex-end}
      .status-item{position:relative;background:none;border:0;padding:.25em 0;font-size:clamp(.66rem,.6rem + .3vw,.75rem);font-weight:600;color:var(--txt);transition:color .2s;text-transform:uppercase;letter-spacing:0.07em;display:inline-flex;align-items:center;gap:.6em;line-height:1.4;white-space:nowrap;font-variant-numeric:tabular-nums;flex-shrink:0}
      .status-item::before{content:'';width:.55em;aspect-ratio:1;border-radius:50%;background:var(--mut);transition:background .2s,box-shadow .2s;flex-shrink:0}
      .status-item[onclick]::after{content:'';position:absolute;inset:-.9em -.5em}
      .status-item[onclick]:hover{text-decoration:underline;text-underline-offset:3px;text-decoration-color:var(--bord)}
      .status-item.idle{color:var(--mut)}
      .status-item.offline{color:var(--dang)}
      .status-item.offline::before{background:var(--dang)}
      .status-item.active::before{background:var(--acc);animation:scanPulse 2s ease-in-out infinite}
      #campStatusHdr::before{background:var(--dang)}
      .statx-ticker{flex:1 1 0;min-width:0;overflow:visible;white-space:normal}
      .statx-track{display:flex;align-items:center;justify-content:flex-end;gap:.4rem 1.25rem;flex-wrap:wrap}
      @media(max-width:760px){.header-bar{flex-wrap:wrap;gap:.75rem}.statx-ticker{flex:1 1 100%;order:3}.statx-track{justify-content:flex-start;gap:.4rem 1.1rem;padding-top:.65rem;border-top:1px solid var(--bord)}.header-bar .theme-toggle{margin-left:auto}}
      #gpsStatus .gps-acc{text-transform:none;letter-spacing:0;font-size:12px;font-weight:700;margin-left:5px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-variant-numeric:tabular-nums}
      #stopAllBtn{padding:7px 16px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;flex-shrink:0}
      #stopAllBtn.disabled{pointer-events:none;opacity:0.55;animation:scanPulse 1.2s ease-in-out infinite}
      @keyframes scanPulse{0%,100%{box-shadow:var(--glow)}50%{box-shadow:0 0 20px rgba(96,160,224,0.3),0 0 40px rgba(96,160,224,0.1)}}
      .tab-buttons{display:flex;gap:6px;margin-bottom:18px;background:rgba(0,0,0,0.1);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);padding:6px;border-radius:10px;border:1px solid var(--bord)}
      .tab-btn{padding:10px 18px;background:transparent;border:none;border-radius:6px;cursor:pointer;color:var(--mut);font-size:13px;font-weight:600;transition:all 0.2s;flex:1;text-align:center}
      .tab-btn.active{background:var(--surf);color:var(--txt);box-shadow:inset 0 1px 0 rgba(255,255,255,0.06),0 0 0 1px var(--bord),0 3px 8px -3px rgba(0,0,0,0.5)}
      .tab-btn:hover:not(.active){color:var(--acc)}
      .tab-content{display:none}
      .tab-content.active{display:block}
      .stat-item{position:relative;overflow:hidden;background:linear-gradient(180deg,var(--surf-hover),var(--surf));backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);border:1px solid var(--bord);padding:18px;border-radius:10px;box-shadow:inset 0 1px 0 rgba(255,255,255,0.05),0 6px 18px -12px rgba(0,0,0,0.6);transition:all 0.2s}
      .stat-item:hover{border-color:var(--bord-focus);transform:translateY(-2px);box-shadow:inset 0 1px 0 rgba(255,255,255,0.08),var(--glow)}
      .stat-label{color:var(--mut);font-size:11px;text-transform:uppercase;margin-bottom:8px;font-weight:700;letter-spacing:0.05em;display:flex;align-items:center;gap:7px}
      .stat-label svg{width:14px;height:14px;stroke:currentColor;color:var(--mut);opacity:0.7;flex-shrink:0}
      .stat-value small{font-size:16px;color:var(--mut);font-weight:500;margin-left:1px}
      .stat-item::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;background:linear-gradient(180deg,var(--bord-focus),transparent 55%);-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;opacity:0.55;pointer-events:none}
      .card-sub{color:var(--mut);font-size:13px;margin:-12px 0 18px;line-height:1.4}
      .brand-shield{width:auto;height:26px;flex-shrink:0}
      .brand-shield path{fill:var(--acc)}
      .stat-value{color:var(--txt);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;font-size:26px;font-weight:700;letter-spacing:-0.02em}
      .stat-spark{position:absolute;right:12px;bottom:12px;width:60px;height:22px;opacity:0.9;pointer-events:none}
      .stat{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:6px;padding:14px 10px;border:1px solid var(--bord);border-radius:10px;background:var(--surf);}
      .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
      .card-header{display:flex;justify-content:space-between;align-items:center;cursor:pointer;user-select:none;margin-bottom:18px;padding:4px 0}
      .card-header:hover h3{color:var(--acc)}
      .card-header h3{margin:0;transition:color 0.2s}
      .footer{text-align:center;font-size:11px;color:var(--mut);padding:18px 0 28px;letter-spacing:.4px;opacity:.75}
      .footer #footerNodeId{color:var(--acc);font-weight:600}
      .collapse-icon{transition:transform 0.3s cubic-bezier(0.4,0,0.2,1);font-size:14px;color:var(--mut)}
      .collapse-icon.open{transform:rotate(90deg)}
      .card-body{overflow:hidden;transition:max-height 0.4s cubic-bezier(0.4,0,0.2,1)}
      .card-body.collapsed{max-height:0!important;margin:0;padding:0}
      details>summary{list-style:none;cursor:pointer;font-weight:600;color:var(--acc);margin-bottom:12px;font-size:13px;padding:10px 0;transition:all 0.2s;border-radius:6px}
      details>summary:hover{color:var(--acch)}
      details>summary::-webkit-details-marker{display:none}
      @media(min-width:900px){.grid-node-diag{display:grid;grid-template-columns:minmax(300px,auto) 1fr;gap:24px}.stat-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}}
      @media(max-width:899px){.grid-node-diag{display:flex;flex-direction:column;gap:20px}.stat-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}.container{padding:20px}.card{padding:18px}h1{font-size:18px}}
      @media(max-width:600px){.header{padding:14px 16px;gap:12px}.header h1{font-size:17px}.page-tabs{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;justify-content:flex-start}.page-tabs::-webkit-scrollbar{display:none}.page-tab-btn{padding:7px 12px;font-size:12px}.theme-toggle{flex-shrink:0}.stat-grid,.diag-grid{grid-template-columns:1fr}input,select,textarea{font-size:16px;padding:10px 14px}.btn{padding:10px 16px;font-size:13px}.container{padding:12px}.card{padding:14px}.tab-btn{padding:8px 12px;font-size:12px}#toast{right:12px;bottom:12px;left:12px}.toast{min-width:0;font-size:13px}}
      @media(max-width:820px){.page-tabs{width:100%;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));overflow:visible}.page-tab-btn{text-align:center;min-height:44px}}
      @media(max-height:500px){.header{position:static}}
      .diag-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
      [data-theme="cyber"]{--bg:#000;--surf:rgba(0,20,0,0.8);--surf-hover:rgba(0,30,0,0.9);--bord:#00cc66;--bord-focus:#00ff88;--txt:#00dd77;--mut:#008855;--acc:#00cc66;--acch:#00ff88;--accbg:rgba(0,204,102,0.1);--succ:#00cc66;--warn:#ffcc00;--dang:#e0604a;--shad:0 0 20px rgba(0,204,102,0.3);--shad-hover:0 0 30px rgba(0,204,102,0.5);--glow:0 0 20px rgba(0,204,102,0.4);--backdrop:none;--c-ble:#3399ff;--c-ble-bg:rgba(51,153,255,0.15);--c-wifi:#00cc66;--c-wifi-bg:rgba(0,204,102,0.1);--c-rand:#008855;--c-known:#00cc66;--c-away:#ffcc00;--c-away-bg:rgba(255,204,0,0.1);--c-ap:#00cc66;--c-alert:#ffcc00;--c-alert-bg:rgba(255,204,0,0.1);--c-ok:#00cc66;--c-err:#ff4444;--c-err-bg:rgba(255,68,68,0.1);--csi-hit:#b98cf5;--csi-hit-bg:rgba(185,140,245,0.12);--dang-glow:rgba(184,96,80,0.2);--sent-alert-bg:linear-gradient(90deg,rgba(139,92,246,.20),rgba(168,85,247,.10));--sent-alert-bord:rgba(139,92,246,.45);--sent-head-bg:linear-gradient(135deg,rgba(139,92,246,.18),rgba(168,85,247,.08))}
      [data-theme="cyber"] body{font-family:'Courier New',monospace;text-shadow:0 0 2px rgba(0,255,0,0.7)}
      .theme-toggle .terminal{opacity:0;transform:scale(0);stroke:var(--acc);fill:none}
      [data-theme="cyber"] .theme-toggle .sun{opacity:0;transform:rotate(90deg) scale(0)}
      [data-theme="cyber"] .theme-toggle .moon{opacity:0;transform:rotate(90deg) scale(0)}
      [data-theme="cyber"] .theme-toggle .terminal{opacity:1;transform:scale(1)}
      .page-tabs{display:flex;gap:4px;background:var(--surf-hover);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);padding:4px;border-radius:12px;border:1px solid var(--bord)}
      .page-tab-btn{padding:8px 16px;background:transparent;border:1px solid transparent;border-radius:9px;cursor:pointer;color:var(--mut);font-size:13px;font-weight:600;transition:all 0.2s;white-space:nowrap}
      .page-tab-btn.active{background:var(--surf);color:var(--txt);box-shadow:inset 0 1px 0 rgba(255,255,255,0.06),0 3px 8px -3px rgba(0,0,0,0.5);border:1px solid var(--bord)}
      .page-tab-btn:hover:not(.active){color:var(--acc)}
      @media(max-width:440px){.page-tabs{gap:2px;justify-content:space-between}.page-tab-btn{padding:6px 8px;font-size:11px}}
      @media(max-width:600px){.page-tabs{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:3px;width:100%;overflow:visible}.page-tab-btn{padding:8px 2px;font-size:12px;text-align:center}}
      .page-tab{display:none}
      .page-tab.active{display:block}
      @media(min-width:901px){#page-results #r{max-height:calc(100vh - 300px);overflow-y:auto}}
      @media(max-width:900px){.sa-wrap,.pcap-list,#savedDevicesList{max-height:none!important;overflow-y:visible!important}}
      @keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}
      #data-table{width:100%;border-collapse:collapse;font-size:15px}
      #data-table th{position:sticky;top:0;background:var(--surf);border-bottom:2px solid var(--bord);padding:9px 12px;text-align:left;font-size:10.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--mut);cursor:pointer;user-select:none;white-space:nowrap}
      #data-table th:hover{color:var(--acc)}
      #data-table th .sort-arrow{margin-left:4px;font-size:9px}
      #data-table td{padding:9px 12px;border-bottom:1px solid var(--bord);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:240px}
      #data-table tr:hover{background:var(--accbg)}
      .data-header{display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap}
      .data-header select{width:auto;min-width:160px;padding:9px 34px 9px 13px;font-size:13px;border-radius:9px}
      .data-header input[type="text"]{flex:1;min-width:120px;padding:9px 13px;font-size:13px;border-radius:9px}
      .data-pager{display:flex;align-items:center;justify-content:center;gap:12px;margin-top:12px;font-size:12px;color:var(--mut)}
      .data-pager button{padding:6px 12px}
      .rssi-good{color:var(--succ)}.rssi-mid{color:var(--warn)}.rssi-bad{color:var(--dang)}
      .rand-yes{color:var(--warn);font-weight:600}
      .data-empty{text-align:center;padding:40px 20px;color:var(--mut);font-size:14px}
      html.theme-switching *,html.theme-switching *::before,html.theme-switching *::after{transition:none!important}
      /* ===== Results design system — continuity with System tab ===== */
      /* block components self-space so they read right as direct children of #r (sorted result types) */
      .ar-box{border:1px solid var(--bord);border-radius:10px;padding:12px 14px;margin-bottom:10px;background:var(--surf)}
      .ar-head{font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--txt);margin-bottom:2px}
      .ar-sub{font-size:11px;color:var(--mut);margin-bottom:10px;line-height:1.5}
      .ar-row{display:flex;align-items:center;gap:10px;padding:5px 0}
      .ar-row .ar-name{font-size:12.5px;color:var(--txt);flex:1;min-width:0}
      .ar-row input[type="number"]{width:76px;padding:5px 8px;font-size:12px;text-align:right;font-variant-numeric:tabular-nums}
      .ar-row .ar-unit{font-size:11px;color:var(--mut);width:22px}
      .ar-limits{border-top:1px solid var(--bord);margin-top:8px;padding-top:10px;flex-wrap:wrap}
      .ar-limits .ar-name{flex:0 0 auto;font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em;font-weight:700}
      .ar-free{margin-left:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:var(--mut)}
      .pcap-files-head{display:flex;align-items:center;gap:8px;cursor:pointer;user-select:none;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);padding:4px 0}
      .pcap-files-head:hover{color:var(--acc)}
      .pcap-files-head .collapse-icon{font-size:11px}
      .pcap-count{background:var(--accbg);border:1px solid var(--bord);border-radius:20px;padding:1px 8px;font-size:10px;color:var(--txt);font-variant-numeric:tabular-nums}
      .pcap-files-head .btn.danger{margin-left:auto;padding:4px 10px;font-size:11px;border-width:1px}
      #pcapFilesBody{overflow:hidden;transition:max-height 0.3s cubic-bezier(0.4,0,0.2,1)}
      #pcapFilesBody.collapsed{max-height:0!important}
      .pcap-list{display:flex;flex-direction:column;gap:6px;margin-top:8px;max-height:60vh;overflow-y:auto;overscroll-behavior:contain}
      .pcap-row{display:grid;grid-template-columns:auto minmax(0,1fr) auto auto auto;align-items:center;gap:8px;background:var(--surf);border:1px solid var(--bord);border-radius:8px;padding:7px 10px}
      .pcap-radio{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;flex-shrink:0}
      .pcap-radio svg{width:16px;height:16px}
      .pcap-radio.wifi{color:var(--c-wifi)}
      .pcap-radio.ble{color:var(--c-ble)}
      .pcap-row-name{display:flex;align-items:center;gap:6px;min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:var(--txt)}
      .pcap-row-text{min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
      .pcap-auto{flex-shrink:0;font-family:inherit;font-size:9px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);border:1px solid var(--bord);border-radius:4px;padding:0 4px}
      .pcap-row-size{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;font-size:11px;color:var(--mut);white-space:nowrap}
      .pcap-act{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;flex-shrink:0;padding:0;border:1px solid var(--bord);border-radius:7px;background:var(--surf);color:var(--mut);cursor:pointer;transition:color .15s,border-color .15s}
      .pcap-act svg{width:15px;height:15px}
      .pcap-act:hover{color:var(--acc);border-color:var(--acc)}
      .pcap-act.del:hover{color:var(--dang);border-color:var(--dang)}
      .pcap-act.rec{color:var(--acc);border-color:transparent;background:transparent;cursor:default;animation:pulse 1.5s ease-in-out infinite}
      .pcap-row.recording .pcap-row-name{color:var(--acc)}
      .pcap-empty{font-size:12px;color:var(--mut);padding:6px 2px}
      .res-hero,.res-card,.res-section,.res-callout{margin-bottom:14px}
      .res-list{display:flex;flex-direction:column;gap:12px}
      .fl-empty{color:var(--mut);font-size:13px;padding:14px 2px}
      .res-list>.res-card,.res-section-body>.res-card{margin-bottom:0}
      .res-hero{background:linear-gradient(180deg,var(--surf-hover),var(--surf));border:1px solid var(--bord);border-radius:12px;padding:18px 20px;box-shadow:inset 0 1px 0 rgba(255,255,255,0.05),0 6px 18px -12px rgba(0,0,0,0.6);position:relative;overflow:hidden}
      .res-hero::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;background:linear-gradient(180deg,var(--bord-focus),transparent 55%);-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;opacity:0.5;pointer-events:none}
      .res-hero-top{display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap}
      .res-hero-act{margin-left:auto;min-block-size:2.75rem}
      .res-hero-title{font-size:15px;font-weight:700;letter-spacing:-0.01em;color:var(--txt);display:inline-flex;align-items:center;gap:8px;line-height:1.2}
      .res-hero-title svg{width:17px;height:17px;stroke:var(--acc);fill:none;flex-shrink:0}
      .res-scanning{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:var(--acc);animation:pulse 1.5s ease-in-out infinite}
      .res-scanning::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--acc);box-shadow:0 0 8px var(--acc)}
      .res-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px}
      .res-stat{background:var(--surf);border:1px solid var(--bord);border-radius:9px;padding:11px 13px}
      .res-stat-lab{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:var(--mut);margin-bottom:6px;display:flex;align-items:center;gap:6px}
      .res-stat-val{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;font-size:22px;font-weight:700;letter-spacing:-0.02em;color:var(--txt);line-height:1}
      .res-stat-val small{font-size:12px;color:var(--mut);font-weight:500;margin-left:2px}
      .res-stat.danger .res-stat-val{color:var(--dang)}
      .res-stat.warn .res-stat-val{color:var(--warn)}
      .res-stat.ok .res-stat-val{color:var(--succ)}
      /* item card */
      .res-card{background:var(--surf);border:1px solid var(--bord);border-radius:11px;padding:16px 18px 16px 20px;transition:border-color .2s,transform .2s,box-shadow .2s;position:relative;overflow:hidden}
      .res-card:hover{border-color:var(--bord-focus);transform:translateY(-1px);box-shadow:var(--glow)}
      .res-card::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:transparent;transition:background .2s}
      .res-card.acc::before{background:var(--acc)}
      .res-card.alert::before{background:var(--warn)}
      .res-card.danger::before{background:var(--dang)}
      .res-card.ok::before{background:var(--succ)}
      .res-card.ble::before{background:var(--c-ble)}
      [data-theme="light"]{--tgt:#4080c8;--tgtbg:rgba(64,128,200,0.07)}
      [data-theme="dark"]{--tgt:#4c8dff;--tgtbg:rgba(76,141,255,0.1)}
      [data-theme="cyber"]{--tgt:#00cc66;--tgtbg:rgba(0,204,102,0.1)}
      .res-card.target{border-color:var(--tgt);background:var(--surf);box-shadow:var(--glow)}
      .res-card.target::before{background:var(--tgt)}
      /* 3-zone horizontal band: identity | meta (fills the middle) | metric */
      .res-row-main{display:flex;align-items:center;gap:10px 20px;flex-wrap:wrap}
      .res-row-main:has(>.res-metric,>.res-metrics){display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px 16px;align-items:center}
      .res-row-main:has(>.res-metric,>.res-metrics)>*{grid-column:1;min-width:0}
      .res-row-main:has(>.res-metric,>.res-metrics)>.res-metric,.res-row-main:has(>.res-metric,>.res-metrics)>.res-metrics{grid-column:2;grid-row:1/span 2;margin-left:0}
      .res-card-head:has(>.res-metric,>.res-metrics){display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px 16px;align-items:center}
      .res-card-head:has(>.res-metric,>.res-metrics)>*{grid-column:1;min-width:0}
      .res-card-head:has(>.res-metric,>.res-metrics)>.res-metric,.res-card-head:has(>.res-metric,>.res-metrics)>.res-metrics{grid-column:2;grid-row:1/span 2;margin-left:0}
      [data-theme="light"] #r .res-card,[data-theme="light"] #r .res-section{--acc:var(--txt);--accbg:rgba(0,0,0,0.05);--succ:hsl(145 60% 32%);--c-ok:hsl(145 60% 32%);--c-known:hsl(0 0% 40%);--c-ap:hsl(0 0% 40%)}
      [data-theme="dark"] #r .res-card,[data-theme="dark"] #r .res-section{--acc:var(--txt);--accbg:rgba(255,255,255,0.06);--succ:hsl(145 55% 55%);--c-ok:hsl(145 55% 55%);--c-known:hsl(0 0% 42%);--c-ap:hsl(0 0% 42%)}
      .res-id-line{display:flex;align-items:center;gap:4px 10px;flex-wrap:wrap;min-width:0}
      .res-id-line .res-ident.name{font-size:17px;color:var(--txt)}
      .res-id-line .res-mac{font-size:16px;color:var(--txt);opacity:.72}
      .res-track-id{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0}
      .res-track>summary:has(>.res-metrics){display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:8px 16px;align-items:center}
      .res-track>summary:has(>.res-metrics)>.res-caret{grid-column:1;grid-row:1/span 2}
      .res-track>summary:has(>.res-metrics)>.res-track-id,.res-track>summary:has(>.res-metrics)>.res-meta{grid-column:2;min-width:0}
      .res-track>summary:has(>.res-metrics)>.res-metrics{grid-column:3;grid-row:1/span 2;margin-left:0}
      @media(max-width:600px){.res-row-main>.res-metrics,.res-card-head>.res-metrics,.res-track>summary>.res-metrics{flex-direction:column;align-items:flex-end;gap:8px}}
      .res-card-head{display:flex;justify-content:space-between;align-items:center;gap:12px 20px;flex-wrap:wrap}
      .res-id{min-width:0;display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex-shrink:0}
      .res-meta{flex:1 1 160px;min-width:0;display:flex;align-items:center;gap:8px 18px;flex-wrap:wrap;font-size:14px;color:var(--mut);line-height:1.4}
      .res-meta>span{display:inline-flex;align-items:center;gap:6px}
      .res-meta strong{color:var(--txt);font-weight:600}
      .res-mac{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15.5px;font-weight:700;letter-spacing:0.02em;color:var(--txt);display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap;word-break:break-all}
      .res-mac.acc{color:var(--acc)}
      .res-mac.warn{color:var(--warn)}
      /* identifier floor: literal MACs and device/network names never render below 15px */
      .res-ident{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px;font-weight:700;letter-spacing:0.02em;color:var(--txt);word-break:break-all}
      .res-ident.name{font-family:inherit;letter-spacing:0;word-break:break-word}
      /* tap an identifier to copy it — DOM churn during a scan makes drag-select unreliable */
      #r .res-mac,#r .res-ident:not(.name),#r .res-row>span:first-child{cursor:copy;border-radius:5px;transition:background .12s,box-shadow .12s}
      #r .res-mac:hover,#r .res-ident:not(.name):hover,#r .res-row>span:first-child:hover{background:var(--accbg);box-shadow:0 0 0 4px var(--accbg)}
      #r .res-copied{background:var(--accbg);box-shadow:0 0 0 4px var(--accbg);color:var(--acc)}
      .csi-spark{flex:1 1 120px;min-width:0;max-width:200px;height:30px;overflow:visible}
      .csi-spark.big{flex:none;width:100%;max-width:none;height:96px;display:block}
      .csi-spark polyline{fill:none;stroke:var(--acc);stroke-width:1.6;vector-effect:non-scaling-stroke}
      .csi-spark .csi-fill{fill:var(--accbg);stroke:none}
      .csi-spark .csi-dot{fill:var(--acc)}
      .csi-spark .csi-trig{stroke:var(--mut);stroke-width:1;stroke-dasharray:3 3;opacity:.55;vector-effect:non-scaling-stroke}
      .csi-state{display:flex;align-items:center;gap:18px;flex-wrap:wrap;background:var(--surf);border:1px solid var(--bord);border-left:5px solid var(--mut);border-radius:12px;padding:20px 22px;margin-bottom:14px;transition:border-color .25s,background .25s}
      .csi-state.still{border-left-color:var(--acc)}
      .csi-state.move{border-left-color:var(--csi-hit);background:var(--csi-hit-bg)}
      .csi-state.cal{border-left-color:var(--mut)}
      .csi-state-l{flex:1 1 260px;min-width:0}
      .csi-state-word{font-size:30px;font-weight:700;letter-spacing:-0.02em;line-height:1.1;color:var(--txt)}
      .csi-state.move .csi-state-word{color:var(--csi-hit)}
      .csi-exp{display:inline-block;margin-bottom:6px;padding:3px 9px;border:1px solid var(--bord);border-radius:999px;background:var(--surf);color:var(--mut);font-size:10.5px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap}
      .csi-state-sub{font-size:13.5px;color:var(--mut);margin-top:4px;line-height:1.45}
      .csi-bar{position:relative;height:7px;border-radius:99px;background:var(--accbg);margin-top:14px;overflow:hidden}
      .csi-bar i{display:block;height:100%;border-radius:99px;background:var(--acc);transition:width .35s ease}
      .csi-state.move .csi-bar i{background:var(--csi-hit)}
      .csi-bar b{position:absolute;top:-3px;width:2px;height:13px;background:var(--mut);opacity:.6}
      .csi-state-r{text-align:right;flex-shrink:0;margin-left:auto}
      .csi-act{font-size:38px;font-weight:700;font-variant-numeric:tabular-nums;letter-spacing:-0.03em;line-height:1;color:var(--txt)}
      .csi-act small{font-size:17px;color:var(--mut);font-weight:500}
      .csi-state.move .csi-act{color:var(--csi-hit)}
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(      .fpv-grid{display:grid;grid-template-columns:18px repeat(8,minmax(0,1fr));gap:5px;align-items:stretch}
      .fpv-grid b{font-size:12px;font-weight:700;color:var(--mut);align-self:center;text-align:center}
      .fpv-grid b.top{font-size:11px}
      .fpv-ch{border:1px solid var(--bord);border-radius:7px;background:var(--bg);padding:6px 5px 5px;min-width:0;text-align:center;font-size:12px;font-variant-numeric:tabular-nums;color:var(--txt);line-height:1.1}
      .fpv-ch u{display:block;height:4px;border-radius:2px;margin-top:5px;text-decoration:none;background:linear-gradient(to right,var(--acc) var(--v,0%),var(--bord) var(--v,0%))}
      .fpv-ch.on{border-color:var(--acc);background:color-mix(in srgb,var(--acc) 18%,var(--bg));font-weight:700}
      .fpv-ch.off{border-style:dashed;color:var(--mut);background:transparent}
      .fpv-ch.off u{visibility:hidden}
      .fpv-name{font-size:24px;font-weight:700;letter-spacing:-0.02em;color:var(--acc);line-height:1}
      .fpv-gone .fpv-name{color:var(--mut)}
      .fpv-bar{height:8px;border-radius:4px;margin-top:14px;background:linear-gradient(to right,var(--acc) var(--v,0%),var(--bord) var(--v,0%))}
      .fpv-gone .fpv-bar{background:var(--bord)}
      .res-stats.fpv-stats{grid-template-columns:repeat(3,minmax(0,1fr))}
      @media(max-width:520px){.fpv-stats{gap:7px}.fpv-stats .res-stat{padding:9px}.fpv-stats .res-stat-lab{font-size:8.5px;letter-spacing:.04em}.fpv-grid{gap:3px;grid-template-columns:14px repeat(8,minmax(0,1fr))}.fpv-ch{padding:5px 1px 4px;font-size:10.5px;border-radius:5px}}
      @media(max-width:374px){.fpv-grid{gap:2px}.fpv-ch{padding:5px 0 4px;font-size:9px}}
)HTML"
#endif
R"HTML(      .csi-room{background:var(--surf);border:1px solid var(--bord);border-radius:12px;padding:14px 16px 10px;margin-bottom:14px}
      .csi-heat{display:flex;gap:1px;height:22px;margin-top:12px;border-radius:4px;overflow:hidden}
      .csi-heat i{flex:1 1 0;min-width:0;background:var(--acc);display:block;cursor:pointer}
      .csi-heat i.h0{background:color-mix(in srgb,var(--csi-hit) 8%,transparent)}
      .csi-heat i.h1{background:color-mix(in srgb,var(--csi-hit) 50%,#fff)}
      .csi-heat i.h2{background:color-mix(in srgb,var(--csi-hit) 58%,#fff)}
      .csi-heat i.h3{background:color-mix(in srgb,var(--csi-hit) 66%,#fff)}
      .csi-heat i.h4{background:color-mix(in srgb,var(--csi-hit) 75%,#fff)}
      .csi-heat i.h5{background:color-mix(in srgb,var(--csi-hit) 83%,#fff)}
      .csi-heat i.h6{background:color-mix(in srgb,var(--csi-hit) 92%,#fff)}
      .csi-heat i.h7{background:var(--csi-hit)}
      [data-theme="dark"] .csi-heat i.h1,[data-theme="cyber"] .csi-heat i.h1{background:color-mix(in srgb,var(--csi-hit) 30%,var(--surf))}
      [data-theme="dark"] .csi-heat i.h2,[data-theme="cyber"] .csi-heat i.h2{background:color-mix(in srgb,var(--csi-hit) 45%,var(--surf))}
      [data-theme="dark"] .csi-heat i.h3,[data-theme="cyber"] .csi-heat i.h3{background:color-mix(in srgb,var(--csi-hit) 62%,var(--surf))}
      [data-theme="dark"] .csi-heat i.h4,[data-theme="cyber"] .csi-heat i.h4{background:color-mix(in srgb,var(--csi-hit) 80%,var(--surf))}
      [data-theme="dark"] .csi-heat i.h5,[data-theme="cyber"] .csi-heat i.h5{background:var(--csi-hit)}
      [data-theme="dark"] .csi-heat i.h6,[data-theme="cyber"] .csi-heat i.h6{background:color-mix(in srgb,var(--csi-hit) 82%,#fff)}
      [data-theme="dark"] .csi-heat i.h7,[data-theme="cyber"] .csi-heat i.h7{background:color-mix(in srgb,var(--csi-hit) 64%,#fff)}
      .csi-pick{display:flex;align-items:center;gap:10px;margin-top:8px;padding:6px 12px;border-radius:8px;background:var(--accbg);border:1px solid var(--bord);font-size:13px;color:var(--mut);white-space:nowrap;overflow:hidden}
      .csi-pick b{font-size:15px;color:var(--txt);font-variant-numeric:tabular-nums}
      .csi-pk-ev{padding:1px 8px;border-radius:999px;border:1px solid var(--bord);font-size:12px}
      .csi-pk-ev.on{background:var(--csi-hit);border-color:var(--csi-hit);color:#fff;font-weight:600}
      .csi-pk-bar{flex:1 1 auto;min-width:40px;height:6px;border-radius:3px;background:color-mix(in srgb,var(--csi-hit) 15%,transparent);overflow:hidden}
      .csi-pk-bar u{display:block;height:100%;background:var(--csi-hit);border-radius:3px}
      .csi-pk-pct{font-variant-numeric:tabular-nums;min-width:3ch;text-align:right;color:var(--txt)}
      .csi-room-lab{display:flex;justify-content:space-between;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);margin-top:6px}
      .scan-panel{background:var(--surf);border:1px solid var(--bord);border-radius:12px;overflow:hidden;box-shadow:var(--shad);margin-bottom:16px}
      .picker{display:grid;gap:1px;background:var(--bord);border-bottom:1px solid var(--bord)}
      .pick{background:var(--surf);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:14px 6px;min-height:92px;text-align:center;font-size:12.5px;font-weight:600;line-height:1.25;color:var(--mut);cursor:pointer;position:relative;user-select:none}
      .pick:hover{color:var(--txt);background:var(--surf-hover)}
      .pick.on{color:var(--acc);background:var(--accbg)}
      .pick.on::after{content:'';position:absolute;left:0;right:0;bottom:0;height:3px;background:var(--acc)}
      .pick svg,.card-ico svg,.icon-btn svg,.sched-add svg{fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
      .pick svg{width:24px;height:24px}
      .pick.g-recon svg{color:#5f9e9a}
      .pick.g-detection svg{color:#c2924e}
      .pick.g-capture svg{color:#8f7cc2}
      .scan-work{display:grid;grid-template-columns:minmax(0,1fr) 340px}
      .scan-opts{padding:18px 20px;min-width:0}
      .scan-title{font-size:16px;font-weight:600;margin:0 0 4px}
      .scan-run{padding:18px 20px;border-left:1px solid var(--bord);background:var(--surf-hover);display:flex;flex-direction:column;gap:12px;min-width:0}
      .scan-run>*{min-width:0}
      .sched-head{display:flex;align-items:center;gap:10px;font-size:15px}
      .card-ico{width:30px;height:30px;border-radius:8px;background:var(--accbg);color:var(--acc);display:inline-grid;place-items:center;flex-shrink:0}
      .card-ico svg{width:17px;height:17px}
      .wl{margin-bottom:14px}
      .wl-head{display:flex;align-items:center;gap:10px;margin-bottom:8px}
      .seg{display:inline-flex;border:2px solid var(--bord);border-radius:8px;overflow:hidden}
      .seg button{border:0;background:none;color:var(--mut);font:inherit;font-size:13px;font-weight:600;padding:6px 14px;cursor:pointer;white-space:nowrap}
      .seg button.on{background:var(--accbg);color:var(--acc)}
      .wl-foot{display:flex;align-items:center;gap:8px;margin-top:8px;color:var(--mut);font-size:12px}
      .wl-foot span{margin-right:auto}
      .btn.icon-btn{padding:8px}
      .icon-btn svg{width:16px;height:16px}
      .tile-src{display:none}
      .sched-add{width:100%;display:flex;align-items:center;justify-content:center;gap:8px;padding:11px;border:2px dashed var(--bord);border-radius:10px;background:var(--surf);color:var(--acc);font:inherit;font-size:14px;font-weight:600;cursor:pointer}
      .sched-add svg{width:16px;height:16px}
      .sched-sheet{display:flex;flex-direction:column;gap:2px;border:2px solid var(--acc);border-radius:10px;padding:12px;background:var(--surf)}
      .plan-row>div{min-width:0}
      .sched-sheet input[type="datetime-local"],.plan-row input[type="datetime-local"]{-webkit-appearance:none;appearance:none;display:block;min-width:0;max-width:100%;min-height:44px}
      .sched-lbl{font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut)}
      .sched-empty{font-size:12px;color:var(--mut)}
      .sched-row{display:grid;grid-template-columns:30px 1fr auto;gap:2px 10px;align-items:center;padding:8px 10px;border:1px solid var(--bord);border-radius:10px;margin-bottom:6px;background:var(--surf)}
      .sched-row .card-ico{grid-row:1/3}
      .sched-row b{font-size:13px;min-width:0}
      .sched-row small{grid-column:2;color:var(--mut);font-size:12px}
      .sched-row .btn{grid-row:1/3;grid-column:3}
      .fleet-run{border-top:1px solid var(--bord);padding-top:12px}
      .fleet-run>summary{cursor:pointer;user-select:none;color:var(--txt);margin:0;padding:0;font-size:15px}
      .fleet-run>summary .collapse-icon{margin-left:auto}
      .fleet-run[open]>summary .collapse-icon{transform:rotate(90deg)}
      .plan-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;align-items:end;border:1px solid var(--bord);border-radius:10px;padding:10px;margin-bottom:8px;background:var(--surf)}
      .plan-row .plan-st{grid-column:1/-1;display:flex;align-items:center;gap:8px;font-size:12px;color:var(--mut)}
      .plan-row .plan-st span{flex:1}
      .fl-acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
      .scan-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:0 0 4px}
      .scan-head .scan-title{margin:0}
      .sw-lbl{display:inline-flex;align-items:center;gap:8px;margin:0;font-size:12px;font-weight:600;color:var(--mut);text-transform:none;letter-spacing:0;cursor:pointer}
      .dsw{position:relative;display:inline-block;width:36px;height:20px;cursor:pointer;flex-shrink:0}
      .opt-list{display:flex;flex-direction:column;margin:12px 0;border-top:1px solid var(--bord)}
      .opt-list .opt{display:flex;align-items:center;gap:12px;min-height:48px;margin:0;padding:0 2px;border-bottom:1px solid var(--bord);font-size:14px;font-weight:500;color:var(--txt);text-transform:none;letter-spacing:0;cursor:pointer}
      .opt-list+.opt-row{margin-top:-12px;border-top:0}
      .opt-row{display:flex;flex-direction:column;margin:12px 0;border-top:1px solid var(--bord)}
      .opt-row .sw-lbl{display:flex;justify-content:space-between;gap:12px;min-height:48px;padding:0 2px;border-bottom:1px solid var(--bord);font-size:14px;font-weight:500;color:var(--txt)}
      .scan-acts>.btn{flex:1;min-width:80px;justify-content:center;text-align:center}
      .dsw input{opacity:0;width:0;height:0;position:absolute;margin:0;}
      .dsw-s{position:absolute;inset:0;background:rgba(120,128,160,.45);border:1px solid var(--bord);border-radius:20px;transition:.2s;}
      .dsw-s:before{content:"";position:absolute;height:14px;width:14px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s;box-shadow:0 1px 2px rgba(0,0,0,.4);}
      .dsw input:checked+.dsw-s{background:var(--succ);}
      .dsw input:checked+.dsw-s:before{transform:translateX(16px);}
      .dsw input:focus-visible+.dsw-s{outline:2px solid var(--acc);outline-offset:2px}
      #page-system>.card{margin-bottom:16px}
      .card-header:has(+.card-body.collapsed){margin-bottom:0}
      .set-wrap{display:flex;flex-wrap:wrap;align-items:flex-start;gap:24px}
      .set-nav{flex:0 1 210px;min-width:190px;display:flex;flex-direction:column;gap:2px}
      .set-nav-h{padding:0 10px 10px;font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--mut)}
      .set-nav-b{display:flex;align-items:center;gap:10px;width:100%;min-height:40px;padding:0 10px;border:0;border-radius:6px;background:transparent;color:var(--mut);font:inherit;font-size:14px;font-weight:500;text-align:left;cursor:pointer}
      .set-nav-b:hover{color:var(--txt)}
      .set-nav-b.on{background:var(--surf-hover);color:var(--txt);box-shadow:inset 3px 0 0 var(--acc)}
      .set-nav-b.dz,.set-sec h2.dz{color:var(--dang)}
      .set-nav-b.dz.on{box-shadow:inset 3px 0 0 var(--dang)}
      .set-main{flex:999 1 560px;min-width:0}
      .set-sec{display:none;flex-direction:column;gap:28px}
      .set-sec.on{display:flex}
      .set-sec>header h2{margin:0 0 6px;font-size:22px;font-weight:600}
      .set-sec>header p{color:var(--mut);font-size:14px}
      .set-grp>h3{margin:0 0 10px;font-size:14px;font-weight:600}
      .set-box{border:1px solid var(--bord);border-radius:8px;background:var(--surf)}
      .set-box.dz{border-color:color-mix(in srgb,var(--dang) 45%,var(--bord))}
      .srow{display:flex;flex-wrap:wrap;align-items:center;gap:12px 32px;padding:16px 20px;border-top:1px solid var(--bord)}
      .set-box>.srow:first-child{border-top:0}
      .srow-l{flex:1 1 260px;min-width:0}
      .srow-l>label,.srow-l>b{display:block;margin:0;font-size:14px;font-weight:500;color:var(--txt);text-transform:none;letter-spacing:0}
      .srow-l>p{margin-top:4px;font-size:13px;line-height:1.45;color:var(--mut)}
      .srow-c{flex:0 1 340px;min-width:0;display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:8px}
      .srow-c label.dsw{margin:0}
      .srow-c .num{width:120px;flex:0 0 120px}
      .srow-c input[type=range]{flex:1;min-width:0;padding:0;border:0;background:transparent;box-shadow:none;accent-color:var(--acc)}
      .srow-u{color:var(--mut);font-size:13px}
      .srow-v{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;color:var(--txt)}
      .srow-c .chip-row{margin:0;justify-content:flex-end}
      .srow-msg{margin:0 20px 16px;padding:8px;background:var(--surf-hover);border:1px solid var(--bord);border-radius:6px;font-size:12px}
      .sfoot{display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:12px;padding:12px 20px;border-top:1px solid var(--bord);background:var(--surf-hover);border-radius:0 0 8px 8px}
      .sfoot-t{flex:1 1 260px;font-size:13px;color:var(--mut)}
      .sfoot-b{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px}
      .set-pill{padding:4px 10px;border:1px solid var(--bord);border-radius:999px;font-size:12px}
      @media(max-width:899px){.set-wrap{gap:20px}.set-nav{flex:1 1 100%;flex-direction:row;flex-wrap:wrap;gap:8px}.set-nav-h{display:none}.set-nav-b{width:auto;flex-shrink:0;border:1px solid var(--bord);border-radius:999px;padding:0 14px;white-space:nowrap}.set-nav-b.on{border-color:var(--acc);box-shadow:none}.srow{padding:14px 16px}.srow:not(.tog) .srow-c{flex:1 1 100%;justify-content:flex-start}.srow.tog{flex-wrap:nowrap}.srow.tog .srow-l{flex:1 1 0}.srow.tog .srow-c{flex:0 0 auto}.sfoot{padding:12px 16px;gap:12px 8px}.srow-c .chip-row{justify-content:flex-start}}
      .info-i{display:inline-flex;align-items:center;justify-content:center;width:44px;height:44px;flex:none;background:none;border:0;box-shadow:none;padding:0;margin:0;cursor:pointer;vertical-align:middle}
      .info-i i{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border:2px solid var(--acc);border-radius:50%;color:var(--acc);font:italic 700 15px Georgia,serif}
      .info-src{display:none !important}
      .sfoot .info-i{margin:-8px}
      #infoPop{position:absolute;z-index:10001;width:max-content;max-width:min(320px,calc(100vw - 24px));padding:12px 14px;border:1px solid var(--acc);border-radius:10px;background:linear-gradient(var(--surf),var(--surf)),var(--bg);color:var(--txt);box-shadow:var(--shad-hover);font-size:13px;line-height:1.5;white-space:pre-line;animation:infoIn .14s ease-out}
      #infoPop::before{content:'';position:absolute;left:var(--x);top:-6px;width:10px;height:10px;margin-left:-5px;transform:rotate(45deg);background:inherit;border:solid var(--acc);border-width:1px 0 0 1px}
      #infoPop.up::before{top:auto;bottom:-6px;border-width:0 1px 1px 0}
      @keyframes infoIn{from{opacity:0;transform:translateY(-4px)}}
      @media(max-width:899px){
        .scan-work{grid-template-columns:1fr}
        .scan-run{border-left:0;border-top:1px solid var(--bord)}
        .scan-opts,.scan-run{padding:14px}
        .pick{min-height:80px;font-size:11px;padding:10px 4px}
        .pick svg{width:22px;height:22px}
        body:has(#page-scan.active){padding-bottom:76px}
        #page-scan .scan-go,#page-scan #startDetectionBtn{position:fixed;left:12px;right:12px;bottom:calc(10px + env(safe-area-inset-bottom));width:auto!important;z-index:50}      }
      .det-desc{font-size:12px;color:var(--mut);line-height:1.5;margin-top:8px;padding-left:11px;border-left:2px solid var(--acc);max-width:70ch}
      .res-card.csi-hit::before{background:var(--csi-hit)}
      .csi-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:14px}
      .csi-stats .res-stat{padding:11px 12px;min-width:0}
      .csi-stats .res-stat-lab{font-size:9.5px;letter-spacing:.04em;margin-bottom:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
      .csi-stats .res-stat-val{font-size:20px;white-space:nowrap}
      @media(max-width:560px){.csi-stats{gap:7px}.csi-stats .res-stat{padding:9px 9px}.csi-stats .res-stat-val{font-size:15px}.csi-stats .res-stat-lab{font-size:8.5px}}
      .csi-tech{font-size:12.5px;color:var(--mut);line-height:1.55;margin:0 0 12px;max-width:70ch}
      .csi-det{margin-top:4px}
      .csi-det summary{cursor:pointer;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);padding:9px 0;list-style:none}
      .csi-det summary::-webkit-details-marker{display:none}
      .csi-det summary::before{content:"\25B8";color:var(--acc);margin-right:6px;display:inline-block}
      .csi-det[open] summary::before{content:"\25BE"}
      .csi-det summary:focus-visible{outline:2px solid var(--acc);outline-offset:2px;border-radius:5px}
      .res-line{font-size:14px;color:var(--mut);line-height:1.5}
      .res-line strong{color:var(--txt);font-weight:600}
      .res-metric{text-align:right;flex-shrink:0;display:flex;flex-direction:column;gap:2px;margin-left:auto}
      .res-metrics{display:flex;align-items:center;gap:20px;flex-shrink:0;margin-left:auto}
      .res-metrics .res-metric{margin-left:0}
      .res-metric-val{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums;color:var(--txt);line-height:1.05;letter-spacing:-0.01em}
      .res-metric-val small{font-size:13px;color:var(--mut);font-weight:500;margin-left:1px}
      .res-metric-lab{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:var(--mut)}
      /* mini KV grid inside a card */
      .res-kvs{display:grid;grid-template-columns:repeat(auto-fit,minmax(116px,1fr));gap:10px;margin-top:14px}
      .res-kvs.g5{grid-template-columns:repeat(5,1fr)}
      .res-kv{background:var(--bg);border:1px solid var(--bord);border-radius:9px;padding:11px 13px}
      .res-kv.danger{border-color:var(--dang)}
      .res-kv-lab{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;color:var(--mut);margin-bottom:6px;line-height:1.2}
      .res-kv-val{font-size:18px;font-weight:700;font-variant-numeric:tabular-nums;color:var(--txt);line-height:1.15}
      .res-kv-val.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px}
      .res-kv-val.sm{font-size:15px;font-weight:600}
      .res-kv-val small{font-size:11px;color:var(--mut);font-weight:500}
      /* badges */
      .res-badge{display:inline-flex;align-items:center;gap:4px;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.03em;text-transform:uppercase;border:1px solid var(--bord);background:var(--surf);color:var(--mut);white-space:nowrap;vertical-align:middle;line-height:1.5}
      .res-badge.acc{color:var(--acc);border-color:var(--acc);background:var(--accbg)}
      .res-badge.known{color:#fff;background:var(--c-known);border-color:var(--c-known)}
      .res-badge.target{color:#fff;background:var(--tgt);border-color:var(--tgt)}
      .res-badge.danger{color:var(--dang);border-color:var(--dang);background:var(--c-err-bg)}
      .res-badge.warn{color:var(--warn);border-color:var(--warn);background:var(--c-away-bg)}
      .res-badge.ok{color:var(--succ);border-color:var(--succ);background:var(--accbg)}
      .res-badge.ble{color:var(--c-ble);border-color:var(--c-ble);background:var(--c-ble-bg)}
      .res-badge.wifi{color:var(--c-wifi);border-color:var(--c-wifi);background:var(--c-wifi-bg)}
      .res-badge.muted{color:#fff;background:var(--mut);border-color:var(--mut)}
      .res-badge.rand{color:var(--txt);background:transparent;border-color:var(--txt);opacity:.6}
      .res-badge.ident{color:#fff;background:var(--c-known);border-color:var(--c-known);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
      .res-badge.rand,.res-badge.ident{margin-left:6px}
      .res-mac>.res-badge,.res-meta .res-badge{margin-left:0}
      .res-badge.cls,.res-badge.hue{color:hsl(var(--h) 70% 34%);border-color:hsl(var(--h) 60% 45%);background:hsl(var(--h) 75% 50% / .12)}
      [data-theme="dark"] .res-badge.cls,[data-theme="cyber"] .res-badge.cls,[data-theme="dark"] .res-badge.hue,[data-theme="cyber"] .res-badge.hue{color:hsl(var(--h) 85% 72%);border-color:hsl(var(--h) 70% 55%);background:hsl(var(--h) 75% 50% / .16)}
      .res-tbl{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}
      .res-tbl th{text-align:left;padding:7px 10px;color:var(--mut);font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--bord)}
      .res-tbl td{padding:7px 10px;border-bottom:1px solid var(--bord);color:var(--txt);white-space:nowrap;vertical-align:middle}
      .res-tbl td:first-child{font-weight:600}
      .cls-dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:hsl(var(--h) 70% 34%);margin-right:8px;vertical-align:middle}
      [data-theme="dark"] .cls-dot,[data-theme="cyber"] .cls-dot{background:hsl(var(--h) 85% 72%)}
      /* tags (SSIDs / probes) */
      .res-tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:11px;align-items:center}
      .res-tags-lab{font-size:11px;font-weight:600;color:var(--mut);margin-right:2px}
      .res-tag{padding:4px 11px;border-radius:999px;font-size:15px;font-weight:500;border:1px solid var(--bord);background:var(--bg);color:var(--txt);white-space:nowrap}
      .res-tag.away{border-style:dashed;border-color:var(--c-away);color:var(--c-away);background:var(--c-away-bg)}
      .res-tag sup{font-size:10px;opacity:.7;margin-left:2px}
      .res-tags-2row{row-gap:9px;column-gap:8px;line-height:1.2}
      .res-tag-ssid,.res-tag-more{font-size:14px;line-height:20px;padding:4px 10px}
      .res-tag-ssid{max-width:min(220px,42%);overflow:hidden;text-overflow:ellipsis}
      .res-tag-more{color:var(--mut);border-color:transparent;background:transparent}
      /* note / reason line */
      .res-note{margin-top:12px;padding:10px 12px;background:var(--bg);border:1px solid var(--bord);border-left:3px solid var(--acc);border-radius:8px;font-size:12.5px;color:var(--txt);line-height:1.5}
      .res-note.warn{border-left-color:var(--warn);color:var(--warn)}
      .res-note.danger{border-left-color:var(--dang)}
      .res-note-lab{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);margin-right:6px}
      .ev-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px}
      .ev-ref{min-width:44px;min-height:44px;padding:0;font-size:20px;line-height:1}
      .ev-pick{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px}
      .ev-pick select{min-height:44px;width:100%}
      #evStrip .csi-heat{height:34px}
      .ev-day td{font-size:12px;font-weight:700;color:var(--mut);text-transform:uppercase;letter-spacing:.04em;padding:12px 8px 6px}
      .ev-more{width:100%;min-height:44px;margin-top:10px}
      .ev-tbl{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}
      .ev-tbl td{padding:6px 8px;border-top:1px solid var(--bord);vertical-align:top;overflow-wrap:anywhere}
      .ev-tbl td:first-child{white-space:nowrap;font-variant-numeric:tabular-nums;color:var(--mut)}
      .ev-tbl td:nth-child(2){white-space:nowrap}
      @media(max-width:600px){#evStrip .csi-heat{height:44px;margin-top:10px}#evStrip .csi-room-lab{font-size:10px;letter-spacing:.03em;gap:8px;white-space:nowrap}.ev-tbl,.ev-tbl tbody{display:block;width:100%}.ev-tbl tr{display:grid;grid-template-columns:auto 1fr;gap:4px 10px;padding:10px 0;min-height:44px;border-top:1px solid var(--bord)}.ev-tbl td{padding:0;border-top:0;font-size:14px}.ev-tbl td:nth-child(3){grid-column:1/-1;white-space:normal}.ev-tbl tr.ev-day{display:block;min-height:0;padding:0;border-top:0}.ev-tbl tr.ev-day td{display:block;padding:14px 0 6px}}
      /* sub meta line */
      .res-sub{font-size:12px;color:var(--mut);margin-top:9px;line-height:1.5}
      .res-sub strong{color:var(--txt);font-weight:600}
      /* nested source rows (attack sources, mac list) */
      .res-rows{margin-top:11px;padding:11px 12px;background:var(--bg);border:1px solid var(--bord);border-radius:8px}
      .res-rows-lab{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);margin-bottom:8px}
      .res-row{display:flex;justify-content:space-between;align-items:center;gap:10px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px;font-weight:700;color:var(--txt);padding:7px 0;border-bottom:1px solid var(--bord)}
      .res-row:last-child{border-bottom:none;padding-bottom:0}
      .res-row-meta{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;font-weight:400;color:var(--mut);white-space:nowrap}
      .res-more{padding:8px;text-align:center;color:var(--mut);font-size:11px;font-style:italic}
      /* collapsible section (Node Reports, Baseline devices, MAC lists) */
      .res-section{background:var(--surf);border:1px solid var(--bord);border-radius:12px;padding:14px 16px;box-shadow:var(--shad)}
      .res-section>summary{cursor:pointer;list-style:none;user-select:none;display:flex;align-items:center;gap:9px;font-size:13.5px;font-weight:700;color:var(--acc)}
      .res-section>summary::-webkit-details-marker{display:none}
      .res-section-head{cursor:pointer;user-select:none;display:flex;align-items:center;gap:9px;font-size:13.5px;font-weight:700;color:var(--acc)}
      .res-section>summary .res-caret{transition:transform .2s;font-size:11px;display:inline-block}
      .res-section[open]>summary .res-caret{transform:rotate(90deg)}
      .res-section-body{margin-top:14px;display:flex;flex-direction:column;gap:10px}
      /* track row (rand detect): same 3-zone band as a device card, but collapsible */
      .res-section.res-track{padding:0}
      .res-track>summary{padding:16px 18px 16px 20px;gap:10px 18px;flex-wrap:wrap;font-size:14px;font-weight:400;color:var(--txt)}
      .res-track>summary .res-caret{color:var(--acc);font-size:13px}
      .res-track-body{padding:0 18px 18px 20px;border-top:1px solid var(--bord)}
      /* callout banner (no mesh, impossible, etc.) */
      .res-callout{padding:16px 18px;border-radius:12px;border:1px solid var(--bord);background:var(--surf);display:flex;gap:13px;align-items:flex-start}
      .res-callout.danger{border-color:var(--dang);background:var(--c-err-bg)}
      .res-callout.warn{border-color:var(--warn);background:var(--c-alert-bg)}
      .res-callout svg{width:22px;height:22px;flex-shrink:0;stroke-width:2;fill:none;margin-top:1px}
      .res-callout.danger svg{stroke:var(--dang)}
      .res-callout.warn svg{stroke:var(--warn)}
      .res-callout-title{font-size:14px;font-weight:700;margin-bottom:4px}
      .res-callout.danger .res-callout-title{color:var(--dang)}
      .res-callout.warn .res-callout-title{color:var(--warn)}
      .res-callout-body{font-size:12.5px;color:var(--txt);line-height:1.5}
      /* empty state */
      .res-empty{text-align:center;padding:40px 20px;color:var(--mut);font-size:14px;display:flex;flex-direction:column;align-items:center;gap:12px}
      .res-empty svg{width:34px;height:34px;stroke:var(--mut);fill:none;opacity:.45}
      /* CTA (open in maps) */
      .res-cta{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:11px 18px;margin-top:4px;background:linear-gradient(135deg,var(--acc),var(--acch));border:1px solid var(--acc);border-radius:9px;color:#fff;text-decoration:none;font-weight:600;font-size:13px;box-shadow:var(--glow);transition:filter .2s}
      .res-cta:hover{filter:brightness(1.08)}
      .res-cta svg{width:15px;height:15px;stroke:currentColor;fill:none}
      /* position hero (triangulation estimate) */
      .res-coord{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:12px 0}
      .res-coord .res-kv-val{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px}
      /* results header toolbar (Sort / Clear / Privacy) — aligned to card system */
      .res-toolbar{display:flex;gap:10px 14px;align-items:center;flex-wrap:wrap;padding:10px 12px;margin-bottom:12px;background:var(--bg);border:1px solid var(--bord);border-radius:11px}
      .res-tb-sort,.res-tb-view{display:flex;gap:8px;align-items:center}
      .res-tb-priv{margin-left:auto}
      .res-toolbar-lab{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:var(--mut)}
      .res-toolbar select#sortBy{width:auto;min-width:160px;padding:9px 36px 9px 13px;font-size:13px;font-weight:600;border-radius:9px;box-shadow:none;background-position:right 13px center}
      .res-toolbar .btn{padding:9px 13px;font-size:13px;line-height:1;border-radius:9px}
      .res-toolbar .btn svg{width:11px;height:15px}
      .tb-acts{display:flex;flex-wrap:nowrap;align-items:center;gap:8px;margin-left:auto;min-width:0;max-width:100%}
      .tb-acts .btn{block-size:2.125rem;padding:0 14px;font-size:12px;white-space:nowrap;display:inline-flex;align-items:center;justify-content:center;min-width:0;overflow:hidden;text-overflow:ellipsis}
      .tb-acts .privacy-toggle,.res-toolbar .privacy-toggle{inline-size:2.125rem;block-size:2.125rem;flex:0 0 auto;padding:0!important}
      .privacy-toggle,.icon-btn{display:inline-flex;align-items:center;justify-content:center;inline-size:2.5rem;aspect-ratio:1;padding:0!important;flex-shrink:0}
      .privacy-toggle svg,.icon-btn svg,.res-toolbar .privacy-toggle svg,.res-toolbar .icon-btn svg{inline-size:48%;block-size:auto;aspect-ratio:1}
      @media(max-width:600px){.res-toolbar{display:flex;flex-wrap:nowrap;gap:.5rem;padding:.5rem}.res-tb-sort{flex:1 1 0;min-width:0}.res-tb-sort .btn{flex-shrink:0}.res-tb-priv{margin-left:0}.res-toolbar-lab{display:none}.res-toolbar select#sortBy{flex:1 1 0;min-width:0;width:auto;min-block-size:2.75rem}.res-toolbar .btn,.privacy-toggle,.icon-btn{min-inline-size:2.75rem;min-block-size:2.75rem}.tb-acts{margin-left:0;flex:1 1 100%}.tb-acts .btn{flex:1 1 auto;padding:0 8px;block-size:2.75rem}.tb-acts .privacy-toggle,.res-toolbar .privacy-toggle{flex:0 0 auto;inline-size:2.75rem;block-size:2.75rem}}
      @media(max-width:600px){.res-stats{grid-template-columns:1fr 1fr}.res-kvs,.res-kvs.g5{grid-template-columns:1fr 1fr}.res-toolbar select#sortBy{padding:9px 30px 9px 11px;background-position:right 10px center}#deviceScanHeader .res-stats[data-n="3"]{grid-template-columns:repeat(3,1fr);gap:7px}#deviceScanHeader .res-stats[data-n="3"] .res-stat{padding:9px 8px}#deviceScanHeader .res-stats[data-n="3"] .res-stat-val{font-size:16px}}
    </style>
    <style id="accentScheme"></style>
    <script>
      const AH_SCHEMES={
        dang:{
          default:{light:['#0b6f88','#2b7a90'],dark:['#2fd8e8','#5fc4d0'],cyber:['#00e5ff','#5cf0ff']},
          magenta:{light:['#b01f6e','#9c2e6d'],dark:['#e64fa6','#cc5f9c'],cyber:['#ff2fbf','#ff6fd0']},
          orange:{light:['#b04a08','#a05a20'],dark:['#f08a3c','#d4813f'],cyber:['#ff9410','#ffb04a']},
          cyan:{light:['#0b6f88','#2b7a90'],dark:['#2fd8e8','#5fc4d0'],cyber:['#00e5ff','#5cf0ff']},
          lime:{light:['#5a7a08','#5f7a24'],dark:['#b9e83c','#a2c95a'],cyber:['#d9ff2e','#e6ff70']}
        },
        sent:{
          default:['#5fb0f0','#3d8fd6'],
          violet:['#8b5cf6','#a855f7'],
          teal:['#2dd4bf','#14b8a6'],
          copper:['#e08a44','#c9903f'],
          steel:['#94a3b8','#7a8aa3'],
          ice:['#5fb0f0','#3d8fd6']
        }
      };
      function ahRgba(h,a){const n=parseInt(h.slice(1),16);return 'rgba('+(n>>16&255)+','+(n>>8&255)+','+(n&255)+','+a+')';}
      function ahPref(k){
        try { return localStorage.getItem(k)||'default'; }
        catch(storageErr){ console.warn('ahPref: localStorage read failed (private mode?)', storageErr); return 'default'; }
      }
      function ahSchemeCss(){
        const d=AH_SCHEMES.dang[ahPref('dangScheme')],s=AH_SCHEMES.sent[ahPref('sentScheme')];
        let css='';
        if(d){const bgA={light:'0.06',dark:'0.08',cyber:'0.12'};
          for(const t in bgA){const p=d[t];
            css+='[data-theme="'+t+'"]{--dang:'+p[0]+';--c-err:'+p[1]+';--c-err-bg:'+ahRgba(p[1],bgA[t])+';--dang-glow:'+ahRgba(p[0],'0.22')+'}';}}
        if(s){css+=':root{--sent-alert-bg:linear-gradient(90deg,'+ahRgba(s[0],'.20')+','+ahRgba(s[1],'.10')+');--sent-alert-bord:'+ahRgba(s[0],'.45')+';--sent-head-bg:linear-gradient(135deg,'+ahRgba(s[0],'.18')+','+ahRgba(s[1],'.08')+');--csi-hit:'+s[0]+';--csi-hit-bg:'+ahRgba(s[0],'0.12')+'}';}
        const P='[data-theme="dark"][data-palette="paper"]';
        if(ahPref('dangScheme')==='default')css+=P+'{--dang:#e8707d;--c-err:#d9707b;--c-err-bg:'+ahRgba('#d9707b','0.08')+';--dang-glow:'+ahRgba('#e8707d','0.22')+'}';
        if(ahPref('sentScheme')==='default')css+=P+'{--sent-alert-bg:linear-gradient(90deg,'+ahRgba('#cbe642','.16')+','+ahRgba('#9fb83a','.08')+');--sent-alert-bord:'+ahRgba('#cbe642','.45')+';--sent-head-bg:linear-gradient(135deg,'+ahRgba('#cbe642','.14')+','+ahRgba('#9fb83a','.06')+');--csi-hit:#cbe642;--csi-hit-bg:'+ahRgba('#cbe642','0.12')+'}';
        return css;
      }
      function ahApplyScheme(){
        const el=document.getElementById('accentScheme');
        if(el)el.textContent=ahSchemeCss();
        const ds=document.getElementById('dangSchemeSel'),ss=document.getElementById('sentSchemeSel');
        if(ds)ds.value=ahPref('dangScheme');
        if(ss)ss.value=ahPref('sentScheme');
        const th=document.getElementById('themeSel');
        if(th)th.value=ahThemeVal();
      }
      function ahSetScheme(k,v){
        try { localStorage.setItem(k,v); }
        catch(storageErr){ console.warn('ahSetScheme: localStorage write failed (private mode?)', storageErr); }
        ahApplyScheme();
      }
      let toggleHistory=[];
      function toggleTheme(){const e=document.documentElement,t=e.getAttribute('data-theme'),now=Date.now();e.classList.add('theme-switching');requestAnimationFrame(function(){requestAnimationFrame(function(){e.classList.remove('theme-switching');});});toggleHistory.push(now);toggleHistory=toggleHistory.filter(time=>now-time<2000);if(t==='cyber'){const n=localStorage.getItem('prevTheme')||'light';e.setAttribute('data-theme',n);localStorage.setItem('theme',n);localStorage.removeItem('cyberMode');localStorage.removeItem('prevTheme');toggleHistory=[];return}if(toggleHistory.length>=4&&!localStorage.getItem('cyberMode')){localStorage.setItem('prevTheme',t);e.setAttribute('data-theme','cyber');localStorage.setItem('theme','cyber');localStorage.setItem('cyberMode','1');toggleHistory=[];return}const n='dark'===t?'light':'dark';e.setAttribute('data-theme',n);localStorage.setItem('theme',n)}
      (function(){const d=document.documentElement;d.setAttribute('data-theme',localStorage.getItem('theme')||'dark');d.setAttribute('data-palette',localStorage.getItem('palette')||'paper')})();
      function ahThemeVal(){const d=document.documentElement,t=d.getAttribute('data-theme');return t==='dark'?(d.getAttribute('data-palette')==='paper'?'paper':'blue'):t;}
      function ahSetTheme(v){
        const d=document.documentElement;
        if(v==='light'){d.setAttribute('data-theme','light');}
        else{d.setAttribute('data-theme','dark');d.setAttribute('data-palette',v==='blue'?'blue':'paper');}
        try{localStorage.setItem('theme',v==='light'?'light':'dark');if(v!=='light')localStorage.setItem('palette',v==='blue'?'blue':'paper');localStorage.removeItem('cyberMode');localStorage.removeItem('prevTheme');}
        catch(storageErr){console.warn('ahSetTheme: localStorage write failed (private mode?)',storageErr);}
      }
      ahApplyScheme();
      document.addEventListener('DOMContentLoaded',ahApplyScheme);
      function mnavInit(){
        [['.set-nav','on'],['#det-tabs','active'],['#dataNav','active']].forEach(function(p){
          var nav=document.querySelector(p[0]);
          if(!nav||(nav.previousElementSibling&&nav.previousElementSibling.classList.contains('mnav')))return;
          var sel=document.createElement('select'),grp=null,btns=[];
          sel.className='mnav';
          sel.setAttribute('aria-label',nav.getAttribute('aria-label')||'Sections');
          Array.prototype.forEach.call(nav.children,function(el){
            if(el.tagName==='DIV'){grp=document.createElement('optgroup');grp.label=el.textContent.trim();sel.appendChild(grp);return;}
            if(el.tagName!=='BUTTON')return;
            var o=document.createElement('option');
            o.value=String(btns.length);
            o.textContent=(el.querySelector('span')||el).textContent.trim();
            btns.push(el);
            (grp||sel).appendChild(o);
          });
          var sync=function(){for(var i=0;i<btns.length;i++){if(btns[i].classList.contains(p[1])){sel.value=String(i);return;}}};
          sel.addEventListener('change',function(){var b=btns[+sel.value];if(b)b.click();sync();});
          new MutationObserver(sync).observe(nav,{subtree:true,attributes:true,attributeFilter:['class']});
          nav.parentNode.insertBefore(sel,nav);
          sync();
        });
      }
      document.addEventListener('DOMContentLoaded',mnavInit);
      function infoButtons(){
        document.querySelectorAll('.det-desc,.dn-desc,.ar-sub,.sfoot-t:not(.live),.srow-l>p:not(.live),.set-sec>header p:not(.live),.dn-row p,.sn-row p,[data-info]').forEach(function(el){
          var b=el._info;
          if(!b){
            b=document.createElement('template');b.innerHTML=infoI('');b=b.content.firstChild;
            el._info=b;el.classList.add('info-src');
          }
          if(!b.isConnected){
            var at=el.dataset.infoAt?document.getElementById(el.dataset.infoAt):null,prev=el.previousElementSibling;
            if(at)at.appendChild(b);
            else if(prev&&(/^(B|H2|H3|LABEL|SUMMARY)$/.test(prev.tagName)||prev.matches('.sched-head,.ar-head')))prev.appendChild(b);
            else el.parentNode.insertBefore(b,el);
          }
          b.dataset.tip=el.textContent.trim().replace(/\s*\n\s*/g,'\n');
          var hide=(el.style.display==='none'||!b.dataset.tip)?'none':'';
          if(b.style.display!==hide)b.style.display=hide;
        });
      }
      document.addEventListener('DOMContentLoaded',function(){
        var t=0;
        infoButtons();
        new MutationObserver(function(){clearTimeout(t);t=setTimeout(infoButtons,150);}).observe(document.body,{childList:true,subtree:true,characterData:true,attributes:true,attributeFilter:['style']});
      });
      document.addEventListener('DOMContentLoaded',function(){document.querySelectorAll('div[onclick],span[onclick]').forEach(function(el){if(!el.hasAttribute('tabindex'))el.tabIndex=0;if(!el.hasAttribute('role'))el.setAttribute('role','button');});});
      document.addEventListener('keydown',function(e){if(e.key!=='Enter'&&e.key!==' ')return;var t=e.target;if(t&&t.getAttribute&&t.getAttribute('role')==='button'&&t.hasAttribute('onclick')&&t.tagName!=='BUTTON'){e.preventDefault();t.click();}});
    </script>
  </head>
  <body>
    <!-- Onboarding disclaimer overlay -->
    <div id="ob-overlay" style="display:none;position:fixed;inset:0;z-index:10000;background:#0b0e14;align-items:center;justify-content:center;flex-direction:column">
      <div style="width:min(460px,92vw);max-height:90vh;max-height:90dvh;display:flex;flex-direction:column">
        <div style="text-align:center;padding:32px 0 20px;flex-shrink:0">
          <svg viewBox="0 0 389 449" aria-hidden="true" style="height:72px;margin-bottom:16px"><path fill="#e8ecf0" fill-rule="evenodd" d="M180 337L163 341L141 352L123 367L112 380L112 382L132 403L153 421L175 437L191 447L195 448L218 433L243 414L276 381L252 357L242 350L228 343L206 337ZM147 381L154 375L167 368L186 363L200 363L219 368L229 373L238 379L240 382L209 407L197 415L193 416L166 398L149 384ZM79 343L81 347L95 363L114 343L136 327L159 317L171 314L193 312L194 313L208 313L209 314L220 315L236 320L253 328L270 340L292 363L294 362L308 345L308 343L305 339L288 322L266 306L248 297L220 289L204 288L203 287L185 287L184 288L168 289L155 292L135 299L118 308L104 318ZM44 291L64 322L87 301L115 283L134 274L146 270L174 264L185 264L186 263L212 264L213 265L230 267L255 275L276 285L295 297L309 308L323 322L324 322L343 292L340 289L328 285L295 269L272 255L250 238L230 218L214 198L202 179L194 163L194 161L193 161L193 163L182 184L169 203L149 226L135 239L118 252L93 268L61 284ZM166 243L185 223L193 211L196 213L200 220L209 231L220 242L215 243L209 241L181 241L168 244ZM301 50L298 62L297 78L341 99L352 103L358 107L358 122L357 123L357 135L356 136L356 146L355 147L354 160L379 171L383 141L384 140L386 107L387 106L387 91L388 89L386 87L377 84L368 79L361 77L352 72ZM87 50L64 59L53 65L44 68L35 73L0 88L2 133L3 134L3 143L4 144L7 171L25 164L32 160L30 127L29 126L29 106L90 78L90 66L88 60ZM253 27L253 30L251 33L248 44L247 58L246 59L247 86L255 118L269 147L288 172L309 191L329 204L343 211L370 220L376 194L345 182L329 172L320 165L303 148L290 130L281 112L274 88L273 58L278 38ZM134 27L110 37L108 39L113 55L113 64L114 65L113 84L112 85L111 95L106 111L96 131L82 150L68 164L58 172L47 179L29 188L12 193L12 198L18 220L31 216L50 208L72 195L85 185L102 168L119 145L132 118L138 98L138 93L140 86L141 56L140 55L139 44ZM25 243L35 268L41 267L76 251L100 236L123 217L145 193L155 179L165 162L173 145L181 122L187 96L188 82L189 81L189 48L186 35L187 34L199 34L200 35L200 41L198 49L198 81L199 82L200 96L204 111L204 115L217 152L228 173L241 192L249 202L276 228L302 246L334 262L350 268L353 268L363 244L361 242L349 239L323 228L301 215L283 201L267 185L255 170L245 154L233 128L228 113L223 89L222 51L223 50L224 37L230 17L195 0L171 10L157 18L161 28L165 48L166 71L165 72L164 92L160 111L152 134L146 147L133 168L122 182L102 202L85 215L61 229L38 239Z"/></svg>
          <div style="font-size:22px;font-weight:700;color:#e8ecf0;letter-spacing:-0.02em">Welcome to AntiHunter</div>
          <div style="font-size:13px;color:#6878a0;margin-top:4px">Wi-Fi/BLE Detection Node</div>
        </div>
        <div id="ob-scroll" style="flex:1;overflow-y:auto;padding:0 24px 16px;-webkit-overflow-scrolling:touch">
          <div style="display:flex;align-items:flex-start;gap:14px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:16px;margin-bottom:10px">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#60a0e0" stroke-width="2" stroke-linecap="round" style="flex-shrink:0;margin-top:1px"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
            <div><div style="font-size:14px;font-weight:600;color:#e8ecf0;margin-bottom:4px">Authorized, Defensive Use Only</div><div style="font-size:13px;color:#8898b8;line-height:1.5">Use AntiHunter only on networks, devices, and radio spectrum that you own or have explicit written permission to assess. Surveillance, stalking, harassment, and tracking people without their informed consent are prohibited. Detection and triangulation describe an environment you are authorized to assess; they are not for identifying or following people.</div></div>
          </div>
          <div style="display:flex;align-items:flex-start;gap:14px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:16px;margin-bottom:10px">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#c09040" stroke-width="2" stroke-linecap="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
            <div><div style="font-size:14px;font-weight:600;color:#e8ecf0;margin-bottom:4px">Know the Law Where You Operate</div><div style="font-size:13px;color:#8898b8;line-height:1.5">Radio, interception, wiretap, and computer-misuse laws differ by country and state. Capturing, storing, or decoding radio traffic can be unlawful even when receiving it is not. Confirm each scan mode is lawful where you use it before you turn it on. Receiving drone Remote ID does not authorize you to approach, confront, or interfere with an aircraft or its operator.</div></div>
          </div>
          <div style="display:flex;align-items:flex-start;gap:14px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:16px;margin-bottom:10px">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#60a0e0" stroke-width="2" stroke-linecap="round" style="flex-shrink:0;margin-top:1px"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            <div><div style="font-size:14px;font-weight:600;color:#e8ecf0;margin-bottom:4px">Personal Data</div><div style="font-size:13px;color:#8898b8;line-height:1.5">MAC addresses, probe requests, BLE advertisements, and Remote ID broadcasts can be personal data under GDPR, CCPA, and similar laws. Collect only with a lawful basis, keep only what you need, secure it, and delete it on schedule. Data stays on this node and its SD card; the maintainers never receive it.</div></div>
          </div>
          <div style="display:flex;align-items:flex-start;gap:14px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:16px;margin-bottom:10px">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#c09040" stroke-width="2" stroke-linecap="round" style="flex-shrink:0;margin-top:1px"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
            <div><div style="font-size:14px;font-weight:600;color:#e8ecf0;margin-bottom:4px">No Warranty, Advisory Only</div><div style="font-size:13px;color:#8898b8;line-height:1.5">AntiHunter is provided "AS IS", without warranty of any kind, as set out in the No Liability section of the PolyForm Shield License 1.0.0. Detections are advisory and include false positives and misses. Experimental features, including Sentinel, Triangulation, and MAC randomization correlation, are unvalidated. Do not rely on any result for safety, evidentiary, or investigative decisions.</div></div>
          </div>
          <div style="display:flex;align-items:flex-start;gap:14px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:16px;margin-bottom:10px">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#60a0e0" stroke-width="2" stroke-linecap="round" style="flex-shrink:0;margin-top:1px"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/></svg>
            <div><div style="font-size:14px;font-weight:600;color:#e8ecf0;margin-bottom:4px">Your Responsibility</div><div style="font-size:13px;color:#8898b8;line-height:1.5">You alone are responsible for how you build, deploy, and operate this node and for complying with every law, license, and permit that applies. To the maximum extent permitted by law, the authors, maintainers, and contributors are not liable for any damages from your use, and you agree to indemnify and hold them harmless from claims arising from it. The full terms are in the Legal disclaimer section of the README. If you do not agree, stop and power off the node.</div></div>
          </div>
        </div>
        <div style="padding:12px 24px 28px;flex-shrink:0;text-align:center">
          <div id="ob-hint" style="font-size:13px;color:#aab4cc;margin-bottom:10px;transition:opacity 0.3s">Scroll to read all terms</div>
          <button id="ob-btn" disabled onclick="obAccept()" style="width:100%;padding:14px;border-radius:10px;border:1px solid rgba(255,255,255,0.28);background:rgba(255,255,255,0.10);color:#d4dae6;font-size:16px;font-weight:700;cursor:not-allowed;transition:all 0.5s cubic-bezier(0.4,0,0.2,1)">I Agree</button>
        </div>
      </div>
    </div>
    <style>
      @keyframes ob-glow{0%,100%{box-shadow:0 0 0 0 rgba(64,180,100,0.4)}50%{box-shadow:0 0 24px 4px rgba(64,180,100,0.15)}}
      #ob-btn.ready{background:linear-gradient(135deg,#38a860,#2e8c50);border-color:#38a860;color:#fff;cursor:pointer;animation:ob-glow 2.5s ease-in-out infinite}
      #ob-btn.ready:hover{filter:brightness(1.15);transform:scale(1.02)}
      #ob-scroll::-webkit-scrollbar{width:4px}
      #ob-scroll::-webkit-scrollbar-track{background:transparent}
      #ob-scroll::-webkit-scrollbar-thumb{background:rgba(255,255,255,0.12);border-radius:2px}
    </style>
    <script>
    (function(){
      var ov=document.getElementById('ob-overlay');
      var sc=document.getElementById('ob-scroll');
      var bt=document.getElementById('ob-btn');
      var hn=document.getElementById('ob-hint');
      function chkScroll(){
        if(sc.scrollTop+sc.clientHeight>=sc.scrollHeight-10){
          bt.disabled=false;bt.classList.add('ready');hn.style.opacity='0';
        }
      }
      fetch('/api/onboarding').then(function(r){return r.json()}).then(function(d){
        if(!d.accepted){ov.style.display='flex';setTimeout(chkScroll,100)}
      }).catch(function(){ov.style.display='flex';setTimeout(chkScroll,100)});
      sc.addEventListener('scroll',chkScroll);
      window.obAccept=function(){
        if(bt.disabled)return;
        fetch('/api/onboarding',{method:'POST'}).then(function(){
          location.reload();
        });
      };
    })();
    </script>
    <div id="toast"></div>
    <div id="infoPop" role="status" hidden></div>
    <dialog class="ah-dlg" id="ahDlg" aria-labelledby="ahDlgMsg"><p id="ahDlgMsg"></p><div class="ah-dlg-acts"><button class="btn" type="button" id="ahDlgNo">Cancel</button><button class="btn danger" type="button" id="ahDlgYes">Confirm</button></div></dialog>
    <div class="header">
      <div class="header-bar">
        <h1><svg class="brand-shield" viewBox="0 0 389 449" aria-hidden="true"><path fill-rule="evenodd" d="M180 337L163 341L141 352L123 367L112 380L112 382L132 403L153 421L175 437L191 447L195 448L218 433L243 414L276 381L252 357L242 350L228 343L206 337ZM147 381L154 375L167 368L186 363L200 363L219 368L229 373L238 379L240 382L209 407L197 415L193 416L166 398L149 384ZM79 343L81 347L95 363L114 343L136 327L159 317L171 314L193 312L194 313L208 313L209 314L220 315L236 320L253 328L270 340L292 363L294 362L308 345L308 343L305 339L288 322L266 306L248 297L220 289L204 288L203 287L185 287L184 288L168 289L155 292L135 299L118 308L104 318ZM44 291L64 322L87 301L115 283L134 274L146 270L174 264L185 264L186 263L212 264L213 265L230 267L255 275L276 285L295 297L309 308L323 322L324 322L343 292L340 289L328 285L295 269L272 255L250 238L230 218L214 198L202 179L194 163L194 161L193 161L193 163L182 184L169 203L149 226L135 239L118 252L93 268L61 284ZM166 243L185 223L193 211L196 213L200 220L209 231L220 242L215 243L209 241L181 241L168 244ZM301 50L298 62L297 78L341 99L352 103L358 107L358 122L357 123L357 135L356 136L356 146L355 147L354 160L379 171L383 141L384 140L386 107L387 106L387 91L388 89L386 87L377 84L368 79L361 77L352 72ZM87 50L64 59L53 65L44 68L35 73L0 88L2 133L3 134L3 143L4 144L7 171L25 164L32 160L30 127L29 126L29 106L90 78L90 66L88 60ZM253 27L253 30L251 33L248 44L247 58L246 59L247 86L255 118L269 147L288 172L309 191L329 204L343 211L370 220L376 194L345 182L329 172L320 165L303 148L290 130L281 112L274 88L273 58L278 38ZM134 27L110 37L108 39L113 55L113 64L114 65L113 84L112 85L111 95L106 111L96 131L82 150L68 164L58 172L47 179L29 188L12 193L12 198L18 220L31 216L50 208L72 195L85 185L102 168L119 145L132 118L138 98L138 93L140 86L141 56L140 55L139 44ZM25 243L35 268L41 267L76 251L100 236L123 217L145 193L155 179L165 162L173 145L181 122L187 96L188 82L189 81L189 48L186 35L187 34L199 34L200 35L200 41L198 49L198 81L199 82L200 96L204 111L204 115L217 152L228 173L241 192L249 202L276 228L302 246L334 262L350 268L353 268L363 244L361 242L349 239L323 228L301 215L283 201L267 185L255 170L245 154L233 128L228 113L223 89L222 51L223 50L224 37L230 17L195 0L171 10L157 18L161 28L165 48L166 71L165 72L164 92L160 111L152 134L146 147L133 168L122 182L102 202L85 215L61 229L38 239Z"/></svg><span class="wm">Anti<b>Hunter</b></span></h1>
        <div class="statx-ticker"><div class="statx-track" id="statxTrack">
            <div class="status-item idle" id="scanStatus">Idle</div>
              <div class="status-item" id="gpsStatus">GPS</div>
              <div class="status-item active" id="campStatusHdr" style="display:none;cursor:pointer;" onclick="campHdrStop()" title="Campaign recording. Click to stop">REC</div>
              <div class="status-item" id="meshTxStatus" style="display:none;cursor:pointer;" onclick="cancelMeshDrain()" title="Click to cancel pending mesh TX">Mesh TX 0/0</div>
              <div class="status-item" id="sentStatusHdr" onclick="sentinelToggleHdr()" style="cursor:pointer;display:none;" title="Click to toggle Sentinel">SENTINEL</div>
        </div></div>
        <div class="theme-toggle" onclick="toggleTheme()" title="Toggle theme">
          <svg class="sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <circle cx="12" cy="12" r="5"/>
            <line x1="12" y1="1" x2="12" y2="3"/>
            <line x1="12" y1="21" x2="12" y2="23"/>
            <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/>
            <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/>
            <line x1="1" y1="12" x2="3" y2="12"/>
            <line x1="21" y1="12" x2="23" y2="12"/>
            <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/>
            <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>
          </svg>
          <svg class="moon" viewBox="0 0 24 24" fill="currentColor">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
          </svg>
          <svg class="terminal" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <rect x="2" y="3" width="20" height="14" rx="2" ry="2"/>
            <line x1="8" y1="21" x2="16" y2="21"/>
            <line x1="12" y1="17" x2="12" y2="21"/>
            <polyline points="6 8 10 12 6 16"/>
            <line x1="12" y1="12" x2="18" y2="12"/>
          </svg>
        </div>
        <a class="btn danger" href="/stop" id="stopAllBtn" onclick="return stopScan(event)" style="display:none;">STOP</a>
      </div>
      <div class="page-tabs">
        <div class="page-tab-btn active" onclick="switchPage('scan')">Scan</div>
        <div class="page-tab-btn" onclick="switchPage('results')">Results</div>
        <div class="page-tab-btn" onclick="switchPage('system')">System</div>
        <div class="page-tab-btn" onclick="switchPage('data')">Data</div>
        <div class="page-tab-btn" onclick="switchPage('detect')">Sentinel</div>
      </div>
    </div>
    <script>
      (function(){
        var N=14,BUF={},PREV={},
            COL={wifiFrames:'#4c8dff',bleFrames:'#6ba5ff',uniqueDevices:'#37d39b',temperature:'#f5b547'},
            RATE={wifiFrames:1,bleFrames:1};
        window.pushSpark=function(key,val){
          if(!isFinite(val))return;
          if(RATE[key]){var p=PREV[key];PREV[key]=val;if(p===undefined)return;val=Math.max(0,val-p);}
          var b=BUF[key]||(BUF[key]=[]);b.push(val);if(b.length>N)b.shift();draw(key,b);
        };
        function draw(key,b){
          var svg=document.querySelector('.stat-spark[data-spark="'+key+'"]');
          if(!svg)return;
          if(b.length<2){svg.innerHTML='';return;}
          var W=60,H=22,pad=2,n=b.length,
              mn=Math.min.apply(null,b),mx=Math.max.apply(null,b),rng=(mx-mn)||1,dx=W/(n-1),
              col=COL[key]||'var(--acc)',d='',lx=0,ly=0;
          for(var i=0;i<n;i++){
            var x=i*dx,y=H-pad-((b[i]-mn)/rng)*(H-2*pad);
            d+=(i?' L':'M')+x.toFixed(1)+' '+y.toFixed(1);
            if(i===n-1){lx=x;ly=y;}
          }
          svg.setAttribute('viewBox','0 0 '+W+' '+H);
          svg.setAttribute('preserveAspectRatio','none');
          svg.innerHTML='<path d="'+d+' L'+W+' '+H+' L0 '+H+' Z" fill="'+col+'" opacity="0.12"/>'+
            '<path d="'+d+'" fill="none" stroke="'+col+'" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>'+
            '<circle cx="'+lx.toFixed(1)+'" cy="'+ly.toFixed(1)+'" r="1.6" fill="'+col+'"/>';
        }
      })();
    </script>
    <div class="container">
      <div class="page-tab active" id="page-scan">

      <div id="scanRunBar" style="display:none;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:10px 12px;margin-bottom:12px;background:var(--surf);border:2px solid var(--acc);border-radius:8px;font-size:13px;font-weight:600;">
        <span id="scanRunName"></span>
        <button class="btn alt" type="button" onclick="switchPage('results')">View results</button>
      </div>
      <div class="scan-panel">
        <div class="picker" id="scanPicker"></div>
        <div class="scan-work">
          <div class="scan-opts">
            <div class="scan-head">
              <h2 class="scan-title" id="scanTitle">Device Discovery</h2>
              <label class="sw-lbl" title="Labels BLE devices by advertisement (AirPods, FindMy, Tile...) in every scan. Off saves CPU and heap; existing labels stay. Saved on the node.">Classify BLE devices<span class="dsw"><input type="checkbox" id="bleClassifyScan" onchange="saveBleClassify(this)"><span class="dsw-s"></span></span></label>
              <label class="sw-lbl" title="Also hears Bluetooth 5 long range. Normal BLE gets less listening time. Saved on the node.">BLE long range<span class="dsw"><input type="checkbox" id="bleLongRange" onchange="saveBleLongRange(this)"><span class="dsw-s"></span></span></label>
            </div>
            <div id="paneTarget" style="display:none;">
            <div class="wl">
              <div class="wl-head">
                <div class="seg" id="wlSeg">
                  <button type="button" class="on" onclick="wlTab('f',this)">Targets</button>
                  <button type="button" onclick="wlTab('af',this)">Allow list</button>
                </div>
              </div>
              <form id="f" method="POST" action="/save">
                <textarea id="list" name="list" aria-label="Targets" placeholder="MAC, OUI, or SSID (one per line)&#10;AA:BB:CC:DD:EE:FF&#10;AA:BB:CC&#10;MyHomeWiFi" rows="3"></textarea>
                <div class="wl-foot">
                  <span id="targetCount">0 targets</span>
                  <button class="btn icon-btn" type="submit" title="Save" aria-label="Save"><svg viewBox="0 0 24 24"><path d="M5 3h11l5 5v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M7 3v5h8"/><rect x="7" y="13" width="10" height="8"/></svg></button>
                  <a class="btn icon-btn" href="/export" download="targets.txt" data-ajax="false" title="Export" aria-label="Export"><svg viewBox="0 0 24 24"><path d="M12 3v12M7 10l5 5 5-5M4 21h16"/></svg></a>
                </div>
              </form>
              <form id="af" method="POST" action="/allowlist-save" style="display:none;">
                <textarea id="wlist" name="list" aria-label="Allow list" placeholder="DD:EE:FF&#10;11:22:33:44:55:66" rows="3"></textarea>
                <div class="wl-foot">
                  <span id="allowlistCount">0 allowlisted</span>
                  <button class="btn icon-btn" type="submit" title="Save" aria-label="Save"><svg viewBox="0 0 24 24"><path d="M5 3h11l5 5v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M7 3v5h8"/><rect x="7" y="13" width="10" height="8"/></svg></button>
                  <a class="btn icon-btn" href="/allowlist-export" download="allowlist.txt" data-ajax="false" title="Export" aria-label="Export"><svg viewBox="0 0 24 24"><path d="M12 3v12M7 10l5 5 5-5M4 21h16"/></svg></a>
                </div>
              </form>
            </div>
            <form id="s" method="POST" action="/scan">
              <label style="font-size:11px;">Mode</label>
              <select name="mode" id="scanModeSel" aria-label="Scan mode">
                <option value="0">Wi-Fi</option>
                <option value="1">BLE</option>
                <option value="2" selected>Wi-Fi+BLE</option>
              </select>
              <div style="margin-bottom:8px;">
                <label style="font-size:11px;">Duration (s)</label>
                <input type="number" name="secs" min="0" max="86400" value="60" aria-label="Duration (s)">
              </div>
              
              <div class="opt-list">
                <label class="opt"><input type="checkbox" id="forever" name="forever" value="1"><span>Forever</span></label>
                <label class="opt"><input type="checkbox" id="triangulate" name="triangulate" value="1"><span>Triangulate</span></label>
              </div>
              <div class="opt-row">
                <label class="sw-lbl" title="Tag hits as Getting closer, Moving away, Steady or Measuring">Movement<span class="dsw"><input type="checkbox" id="trendToggle" onchange="setTrendShown(this.checked)"><span class="dsw-s"></span></span></label>
              </div>
              
              <div id="triangulateOptions" style="display:none;margin-bottom:8px;">
                <input type="text" name="targetMac" placeholder="Target MAC" aria-label="Target MAC">
                <label style="font-size:11px;margin-top:8px;">RF Environment</label>
                <select name="rfEnv" id="rfEnvSelect" aria-label="RF environment">
                  <option value="0">Open Sky</option>
                  <option value="1" selected>Suburban</option>
                  <option value="2">Indoor</option>
                  <option value="3">Indoor Dense</option>
                  <option value="4">Industrial</option>
                </select>

                <label id="distTuneLab" style="font-size:11px;margin-top:12px;display:block;">Distance Tuning</label>
                <div style="margin-bottom:6px;">
                  <label style="font-size:10px;color:var(--mut);">Wi-Fi: <span id="wifiPwrDisplay">1.0x</span></label>
                  <input type="range" name="wifiPwr" id="wifiPwrSlider" aria-label="Wi-Fi power multiplier" min="0.1" max="5.0" step="0.1" value="1.0"
                        oninput="document.getElementById('wifiPwrDisplay').innerText = this.value + 'x'"
                        style="width:100%;">
                </div>
                <div style="margin-bottom:4px;">
                  <label style="font-size:10px;color:var(--mut);">BLE: <span id="blePwrDisplay">1.0x</span></label>
                  <input type="range" name="blePwr" id="blePwrSlider" aria-label="BLE power multiplier" min="0.1" max="5.0" step="0.1" value="1.0"
                        oninput="document.getElementById('blePwrDisplay').innerText = this.value + 'x'"
                        style="width:100%;">
                </div>
                <p data-info data-info-at="distTuneLab">Below 1.0 reads closer. Above 1.0 reads farther.</p>
              </div>
              
              <button class="btn primary scan-go" type="submit" style="width:100%;">Start Scan</button>
            </form>
            </div>
            <div id="paneRecon">
            <form id="sniffer" method="POST" action="/sniffer">
              <select name="detection" id="detectionMode" class="tile-src" aria-label="Detection mode">
                <optgroup label="Recon">
                  <option value="device-scan" selected>Device Discovery</option>
                  <option value="probe-scan">Probe Request Scanner</option>
                  <option value="randomization-detection">Randomized MAC Tracer</option>
                  <option value="drone-detection">Drone RID Detection</option>
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(                  <option value="fpv-video">Analog FPV Detection</option>
)HTML"
#endif
R"HTML(                </optgroup>
                <optgroup label="Detection">
                  <option value="baseline">Baseline Anomaly Sniffer</option>
                  <option value="deauth">Deauth Detection</option>
                  <option value="csi-motion">CSI Motion Detection</option>
                </optgroup>
                <optgroup label="Capture">
                  <option value="pcap">Packet Capture</option>
                </optgroup>
              </select>
              <div id="detectionDesc" class="det-desc" data-info-at="scanTitle"></div>

              <div id="csiControls" style="display:none;margin-top:10px;">
                <input type="hidden" name="csiChannel" id="csiChannel" value="0">
                <label id="csiSensLab" style="font-size:11px;">Sensitivity</label>
                <select id="csiPreset" name="csiPreset" aria-label="CSI sensitivity preset" onchange="csiApplyPreset(this.value)">
                  <option value="low" selected>Low (Fewest False Alarms)</option>
                  <option value="medium">Medium (More Sensitive)</option>
                  <option value="high">High (Most Sensitive)</option>
                  <option value="custom">Custom</option>
                </select>
                <div data-info data-info-at="csiSensLab">
                  Coverage is not confined to this room. Movement through a wall reports too.
                  If a room reads wrong, change this before touching Advanced.
                </div>
                <label style="font-size:11px;margin-top:8px;display:block;" title="Minimum seconds between CSI_MOTION messages sent over mesh. 0 sends every alert.">Min. seconds between mesh motion alerts (0 = no limit)</label>
                <input type="number" name="csiMeshGap" id="csiMeshGap" aria-label="CSI mesh alert gap (s)" min="0" max="3600" value="0">
                <details style="margin-top:4px;">
                  <summary style="cursor:pointer;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;opacity:.7;">Advanced</summary>
                  <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:10px 0 8px;">
                    <div>
                      <label style="font-size:11px;">Channel (0 = auto)</label>
                      <input type="number" id="csiChannelAdv" aria-label="CSI channel (0 = auto)" min="0" max="14" value="0"
                             oninput="document.getElementById('csiChannel').value=this.value">
                    </div>
                    <div>
                      <label style="font-size:11px;" title="How long movement must continue before it reports">Movement needed before alerting (s)</label>
                      <input type="number" name="csiDwell" id="csiDwell" aria-label="CSI movement dwell (s)" min="2" max="60" value="8">
                    </div>
                    <div>
                      <label style="font-size:11px;" title="How long stillness must last before it says all-clear">Stillness before all-clear (s)</label>
                      <input type="number" name="csiHold" id="csiHold" aria-label="CSI stillness hold (s)" min="1" max="120" value="5">
                    </div>
                    <div>
                      <label style="font-size:11px;" title="How many devices must see it at once. Lower catches movement in areas only one device reaches">Devices that must agree</label>
                      <input type="number" name="csiSpots" id="csiSpots" aria-label="CSI devices that must agree" min="1" max="12" value="2">
                    </div>
                    <div>
                      <label id="csiThrLab" style="font-size:11px;" title="Raw trigger level. Measure an empty room first and set this above what it reads">Trigger level</label>
                      <input type="number" name="csiThr" id="csiThr" aria-label="CSI trigger level" min="0.005" max="20" step="0.005" value="0.140">
                    </div>
                    <div>
                      <label style="font-size:11px;">Packets in a row before alerting</label>
                      <input type="number" name="csiConsec" id="csiConsec" aria-label="CSI consecutive packets" min="1" max="50" value="3">
                    </div>
                  </div>
                  <div id="csiCalState" data-info data-info-at="csiThrLab">Trigger level is not universal. It depends on the channel the node settles on and the access points in range, so measure an empty room and set it above what that reads.</div>
                  <div class="opt-list">
                  <label class="opt" title="Off: sends about one probe request per second when fixed access points are quiet, so they answer and give a steady signal. On (default): node stays silent and needs a busy access point nearby."><input type="checkbox" id="csiNoTx" name="csiNoTx" value="1" checked><span>Listen only, never transmit</span></label>
                  <label class="opt" title="Off: track only fixed access points, whose signal a body disturbs. On (default): also track phones and watches, which move with the person and read as proximity rather than through-air sensing."><input type="checkbox" id="csiRnd" name="csiRnd" value="1" checked><span>Include randomized-MAC devices (phones, watches)</span></label>
                  <label class="opt"><input type="checkbox" id="csiTelem" name="csiTelem" value="1"><span>Per-packet score to serial</span></label>
                  <label class="opt"><input type="checkbox" id="csiRaw" name="csiRaw" value="1"><span>Raw CSI to serial</span></label>
                  </div>
                </details>
              </div>

              <div id="probeScanModeControls" style="display:none;margin-top:10px;">
                <label style="font-size:11px;">Scan Mode</label>
                <select id="probeScanMode" name="probeScanMode" aria-label="Probe scan mode">
                  <option value="0">Wi-Fi Only</option>
                  <option value="2" selected>Wi-Fi + BLE</option>
                  <option value="1">BLE Only</option>
                </select>
                <div class="opt-list"><label class="opt"><input type="checkbox" name="broadcastAll" value="1"><span>Broadcast All Probes (mesh)</span></label></div>
              </div>
              <div id="droneScanModeControls" style="display:none;margin-top:10px;">
                <label style="font-size:11px;">Scan Mode</label>
                <select id="droneScanMode" name="droneScanMode" aria-label="Drone scan mode">
                  <option value="0">Wi-Fi Only</option>
                  <option value="2" selected>Wi-Fi + BLE</option>
                  <option value="1">BLE Only</option>
                </select>
              </div>
              <div id="randomizationModeControls" style="display:none;margin-top:10px;">
                <label style="font-size:11px;">Scan Mode</label>
                <select id="randomizationMode" name="randomizationMode" aria-label="Randomization scan mode">
                  <option value="0">Wi-Fi Only</option>
                  <option value="2" selected>Wi-Fi + BLE</option>
                  <option value="1">BLE Only</option>
                </select>
              </div>
              <div id="deviceScanModeControls" style="display:none;margin-top:10px;">
                <label style="font-size:11px;">Scan Mode</label>
                <select id="deviceScanMode" name="deviceScanMode" aria-label="Device scan mode">
                  <option value="0">Wi-Fi Only</option>
                  <option value="2" selected>Wi-Fi + BLE</option>
                  <option value="1">BLE Only</option>
                </select>
                <div class="opt-list"><label class="opt"><input type="checkbox" name="captureProbes" value="1"><span>Capture Probes</span></label></div>
              </div>
              <div id="pcapControls" style="display:none;margin-top:10px;">
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                  <div>
                    <label style="font-size:11px;">Radio</label>
                    <select id="pcapRadio" name="pcapRadio" aria-label="PCAP radio">
                      <option value="0" selected>Wi-Fi</option>
                      <option value="1">BLE</option>
                    </select>
                  </div>
                  <div id="pcapBandWrap" style="display:none;">
                    <label style="font-size:11px;">Band</label>
                    <select id="pcapBand" name="pcapBand" aria-label="PCAP band">
                      <option value="0" selected>2.4 GHz</option>
                      <option value="1">5 GHz</option>
                      <option value="2">2.4 + 5 GHz</option>
                    </select>
                  </div>
                </div>
                <details style="margin-top:8px;">
                  <summary style="cursor:pointer;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;opacity:.7;">Advanced</summary>
                  <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:10px 0 8px;">
                    <div>
                      <label style="font-size:11px;">Channels (blank = RF settings)</label>
                      <input type="text" id="pcapChannels" name="pcapChannels" placeholder="1,6,11" aria-label="PCAP channels">
                    </div>
                    <div>
                      <label style="font-size:11px;">Dwell (ms)</label>
                      <input type="number" id="pcapDwell" name="pcapDwell" aria-label="PCAP dwell (ms)" min="50" max="5000" step="50" value="250">
                    </div>
                    <div>
                      <label style="font-size:11px;">Max file size (MB)</label>
                      <input type="number" id="pcapMaxFile" name="pcapMaxFile" aria-label="PCAP max file size (MB)" min="8" max="300" step="1" value="100">
                    </div>

                  </div>
                  <div class="opt-list"><label class="opt"><input type="checkbox" name="pcapMgmtOnly" value="1"><span>Management frames only</span></label></div>
                </details>
              </div>
              <div id="standardDurationControls" style="margin-top:10px;">
                <label style="font-size:11px;">Duration (s)</label>
                <input type="number" name="secs" min="0" max="86400" value="60" id="detectionDuration" aria-label="Detection duration (s)">
                <div class="opt-list"><label class="opt"><input type="checkbox" id="forever3" name="forever" value="1"><span>Forever</span></label></div>
              </div>
              
              <div id="baselineConfigControls" style="display:none;margin-top:10px;">
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;">
                  <div>
                    <label style="font-size:11px;">RSSI</label>
                    <select id="baselineRssiThreshold" name="rssiThreshold" aria-label="Baseline RSSI threshold">
                      <option value="-40">-40</option>
                      <option value="-50">-50</option>
                      <option value="-60" selected>-60</option>
                      <option value="-70">-70</option>
                      <option value="-80">-80</option>
                    </select>
                  </div>
                  <div>
                    <label style="font-size:11px;">Baseline</label>
                    <select id="baselineDuration" name="baselineDuration" aria-label="Baseline duration">
                      <option value="300" selected>5m</option>
                      <option value="600">10m</option>
                      <option value="900">15m</option>
                    </select>
                  </div>
                </div>
                
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;">
                  <div>
                    <label style="font-size:11px;">RAM Cache (Non-SD defaults to 1500)</label>
                    <input type="number" id="baselineRamSize" name="ramCacheSize" aria-label="Baseline RAM cache size" min="200" max="500" value="400">
                  </div>
                  <div>
                    <label style="font-size:11px;" title="Time a device must be unseen before marked as disappeared from baseline">Marked Absent (s)</label>
                    <input type="number" id="absenceThreshold" aria-label="Marked absent (s)" min="30" max="600" value="120">
                  </div>
                  <div>
                    <label style="font-size:11px;" title="Window after disappearance during which reappearance triggers an anomaly alert">Seen Reappear (s)</label>
                    <input type="number" id="reappearanceWindow" aria-label="Seen reappear (s)" min="60" max="1800" value="300">
                  </div>
                  <div>
                    <label style="font-size:11px;" title="Minimum RSSI change in dBm to flag as significant signal strength variation">RSSI Variation dB</label>
                    <input type="number" id="rssiChangeDelta" aria-label="RSSI variation (dB)" min="5" max="50" value="20">
                  </div>
                </div>

                <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px;align-items:end;">
                  <div class="opt-list"><label class="opt" title="When a device that is not in the baseline or on the allow list appears, the node runs a triangulation on it with the mesh, then resumes monitoring"><input type="checkbox" id="baselineTrilat" onchange="saveBaselineTrilat()"><span>Triangulate new devices</span></label></div>
                  <div>
                    <label style="font-size:11px;" title="How long each triangulation runs">Triangulate for (s)</label>
                    <input type="number" id="baselineTrilatSecs" aria-label="Triangulate for (s)" min="10" max="3600" value="60" onchange="saveBaselineTrilat()">
                  </div>
                </div>

                <label style="font-size:11px;">Monitor (s)</label>
                <input type="number" name="secs" min="0" max="86400" value="300" id="baselineMonitorDuration" aria-label="Baseline monitor duration (s)">
                <div class="opt-list"><label class="opt"><input type="checkbox" id="foreverBaseline" name="forever" value="1"><span>Forever</span></label></div>
              </div>
              
              <div class="scan-acts" style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px;">
                <button class="btn primary" type="submit" id="startDetectionBtn">Start</button>
                <button class="btn alt" type="button" onclick="resetBaseline()" style="display:none;" id="resetBaselineBtn">Clear saved baseline</button>
                <button class="btn alt" type="button" onclick="markBaseline()" style="display:none;" id="markBaselineBtn">Compare from now</button>
                <button type="button" class="btn" id="clearOldBtn" style="display:none;" onclick="clearOldIdentities()">Clear Old</button>
                <button type="button" class="btn" id="resetRandBtn" style="display:none;" onclick="resetRandomizationDetection()">Clear identities</button>
              </div>
              <div class="det-desc" id="markBaselineHint" style="display:none;"></div>

              <div id="pcapFiles" style="display:none;margin-top:12px;">
                <div class="pcap-files-head" onclick="pcapToggleList()">
                  <span class="collapse-icon open" id="pcapFilesIcon">&#9654;</span>
                  <span>Captures</span>
                  <span class="pcap-count" id="pcapCount">0</span>
                  <button type="button" class="btn danger" id="pcapDeleteAllBtn" onclick="event.stopPropagation();pcapDeleteAll()">Delete All</button>
                </div>
                <div id="pcapFilesBody">
                  <div id="pcapFileList" class="pcap-list"></div>
                </div>
              </div>

            </form>
            </div>
          </div>
          <div class="scan-run">
            <div class="sched-head"><span class="card-ico"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg></span><b>Schedule</b></div>
            <div class="det-desc" style="margin:0;">Runs this scan at set times, even with this page closed.</div>
            <button type="button" class="sched-add" id="schedAddBtn" onclick="schedOpen(true)"><svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg><span id="schedAddLbl">Schedule this scan</span></button>
            <div class="sched-sheet" id="schedSheet" style="display:none;">
              <input type="hidden" id="schScan">
              <div><label style="font-size:11px;">Run on</label><select id="schNode" aria-label="Schedule: run on"><option value="">This node</option></select></div>
              <div><label style="font-size:11px;">Start (<span id="schTz">UTC</span>)</label><input type="datetime-local" id="schAt" aria-label="Schedule start (UTC)"></div>
              <div><label style="font-size:11px;">Duration (min)</label><input type="number" id="schDur" aria-label="Schedule duration (min)" min="1" max="1440" value="10" placeholder="10"></div>
              <div><label style="font-size:11px;">Repeat</label>
                <select id="schRep" aria-label="Schedule repeat">
                  <option value="0">Once</option>
                  <option value="3600">Hourly</option>
                  <option value="21600">Every 6 hours</option>
                  <option value="43200">Every 12 hours</option>
                  <option value="86400" selected>Daily</option>
                  <option value="604800">Weekly</option>
                </select>
              </div>
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                <button type="button" class="btn" onclick="schedOpen(false)">Cancel</button>
                <button type="button" class="btn primary" onclick="schedAdd()">Add</button>
              </div>
            </div>
            <div class="sched-lbl">Scheduled</div>
            <div id="schedList"><div class="sched-empty">Nothing scheduled.</div></div>
            <details class="fleet-run" id="fleetPlan" ontoggle="if(this.open)planRefresh()">
              <summary class="sched-head"><span class="card-ico"><svg viewBox="0 0 24 24"><circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="12" r="2.5"/><path d="M8.5 6h3l4 6M8.5 18h3l4-6"/></svg></span><b>Fleet plan</b><span class="collapse-icon">&#9654;</span></summary>
              <div class="det-desc" style="margin:10px 0;">Pick what each node scans and when. Each row goes onto that node's schedule. A node this one can't reach gets its row through the nodes in between.</div>
              <div id="planRows"></div>
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
                <button class="btn" type="button" onclick="planAddRow()">Add row</button>
                <button class="btn primary" type="button" onclick="planSend()">Send plan</button>
              </div>
              <div class="sched-lbl" style="margin-top:12px;">Schedules on another node</div>
              <div style="display:grid;grid-template-columns:1fr auto;gap:8px;align-items:end;">
                <div><label style="font-size:11px;">Node</label><select id="planListNode" aria-label="Fleet plan: node to list"><option value="">Pick a node</option></select></div>
                <button class="btn" type="button" onclick="planList()">Show</button>
              </div>
              <div id="planRemote"><div class="sched-empty">Pick a node and press Show.</div></div>
            </details>
          </div>
        </div>
      </div>
      </div>

      <div class="page-tab" id="page-results">
      <div class="card" style="margin-bottom:16px;">
        <h3 style="margin:0 0 12px;">Scan Results</h3>
        <div class="res-toolbar">
          <div class="res-tb-sort">
            <span class="res-toolbar-lab">Sort</span>
            <select id="sortBy" onchange="applySorting()" aria-label="Sort by">
              <option value="default">Default</option>
              <option value="rssi-desc">RSSI (Strongest)</option>
              <option value="rssi-asc">RSSI (Weakest)</option>
              <option value="confidence-desc">Confidence (High)</option>
              <option value="sessions-desc">Sessions (Most)</option>
              <option value="lastseen-asc">Last Seen (Recent)</option>
              <option value="name-asc">Name (A-Z)</option>
              <option value="type-asc">Type (Wi-Fi/BLE)</option>
              <option value="class-asc">Device class</option>
              <option value="channel-asc">Channel (Low-High)</option>
            </select>
            <button class="btn alt" type="button" onclick="toggleSortOrder()" title="Reverse sort" aria-label="Reverse sort"><svg xmlns="http://www.w3.org/2000/svg" width="10" height="14" viewBox="0 0 10 14" fill="currentColor"><path d="M5 0L10 5H0Z"/><path d="M5 14L0 9H10Z"/></svg></button>
          </div>
          <button class="btn alt privacy-toggle res-tb-priv" id="privacyBtn" type="button" onclick="togglePrivacy()"></button>
          <button class="btn danger res-tb-clear icon-btn" type="button" onclick="clearResults()" title="Clear results" aria-label="Clear results"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/><path d="M10 11v6M14 11v6"/></svg></button>
        </div>
        <div id="baselineStatus" style="display:none;padding:12px;background:var(--surf);border:2px solid var(--acc);border-radius:8px;font-size:12px;margin-bottom:12px;">
          <div id="baselineStatusBody"><div style="color:var(--mut);">No baseline data</div></div>
          <div id="baselineMarkRow" style="display:none;margin-top:12px;">
            <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
              <div class="det-desc" id="markBaselineHint2"></div>
              <button class="btn alt" type="button" onclick="markBaseline()" id="markBaselineBtn2">Compare from now</button>
            </div>
          </div>
          <div id="baselineSavedRow" style="display:none;margin-top:12px;padding-top:12px;border-top:1px solid var(--bord);">
            <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
              <div id="baselineSavedTxt" style="flex:1;min-width:120px;"></div>
              <span id="baselineSavedInfo" data-info></span>
              <button class="btn danger" type="button" onclick="resetBaseline()" id="baselineClearBtn" aria-label="Clear saved baseline" style="min-height:44px;">Clear</button>
            </div>
          </div>
        </div>
        <div id="r" style="margin:0;">No scan data yet.</div>
      </div>
      <div class="card" id="evCard" style="margin-bottom:16px;">
        <div class="ev-head">
          <h3 style="margin:0;">Events</h3>
          <button class="btn alt ev-ref" type="button" onclick="evLoad(true)" aria-label="Refresh">&#8635;</button>
        </div>
        <div class="ev-pick">
          <select id="evRange" onchange="evSetRange(this.value)" aria-label="Time range">
            <option value="0">All time</option>
            <option value="3600">Last hour</option>
            <option value="21600">Last 6 hours</option>
            <option value="86400">Last 24 hours</option>
            <option value="604800">Last 7 days</option>
          </select>
          <select id="evType" onchange="evSetType(this.value)" aria-label="Event type"></select>
        </div>
        <div id="evStrip"><div class="res-note">Loading events...</div></div>
        <div id="evList"></div>
      </div>
      </div>

      <div class="page-tab" id="page-system">

      <div class="set-wrap">
        <nav class="set-nav" aria-label="System sections">
          <div class="set-nav-h">System</div>
          <button type="button" class="set-nav-b on" aria-current="true" data-sec="setDiag" onclick="setSec(this)">Diagnostics</button>
          <button type="button" class="set-nav-b" data-sec="setFleet" onclick="setSec(this)">Fleet</button>
          <div class="set-nav-h" style="padding-top:18px;">Settings</div>
          <button type="button" class="set-nav-b" data-sec="setScan" onclick="setSec(this)">Scanning</button>
          <button type="button" class="set-nav-b" data-sec="setMesh" onclick="setSec(this)">Node &amp; Mesh</button>
          <button type="button" class="set-nav-b" data-sec="setAp" onclick="setSec(this)">Access Point</button>
          <button type="button" class="set-nav-b" data-sec="setSensors" onclick="setSec(this)">Sensors &amp; Power</button>
          <button type="button" class="set-nav-b" data-sec="setStorage" onclick="setSec(this)">Storage</button>
          <button type="button" class="set-nav-b" data-sec="setLook" onclick="setSec(this)">Appearance</button>
          <button type="button" class="set-nav-b dz" data-sec="setDanger" onclick="setSec(this)">Danger Zone</button>
        </nav>
        <div class="set-main">

          <section class="set-sec on" id="setDiag">
            <header><h2>Diagnostics</h2><p class="live">Live node telemetry · <span id="diagNodeId">--</span> · <span id="diagAge">live</span></p></header>
            <div>
          <div class="tab-buttons">
            <div class="tab-btn active" onclick="switchTab('overview')">Overview</div>
            <div class="tab-btn" onclick="switchTab('hardware')">Hardware</div>
            <div class="tab-btn" onclick="switchTab('network')">Network</div>
          </div>
          <div id="overview" class="tab-content active">
            <div class="stat-grid">
              <div class="stat-item"><div class="stat-label"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>Uptime</div><div class="stat-value" id="uptime">--:--:--</div></div>
              <div class="stat-item"><div class="stat-label"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M2 8.5a15 15 0 0 1 20 0"/><path d="M5 12a10 10 0 0 1 14 0"/><path d="M8.5 15.5a5 5 0 0 1 7 0"/><circle cx="12" cy="19" r="1"/></svg>Wi-Fi Frames</div><div class="stat-value" id="wifiFrames">0</div><svg class="stat-spark" data-spark="wifiFrames"></svg></div>
              <div class="stat-item"><div class="stat-label"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M7 7l10 10-5 4V3l5 4L7 17"/></svg>BLE Frames</div><div class="stat-value" id="bleFrames">0</div><svg class="stat-spark" data-spark="bleFrames"></svg></div>
              <div class="stat-item"><div class="stat-label"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg>Target Hits</div><div class="stat-value" id="totalHits">0</div></div>
              <div class="stat-item"><div class="stat-label"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M10 3v2M14 3v2M10 19v2M14 19v2M3 10h2M3 14h2M19 10h2M19 14h2"/></svg>Unique Devices</div><div class="stat-value" id="uniqueDevices">0</div><svg class="stat-spark" data-spark="uniqueDevices"></svg></div>
              <div class="stat-item"><div class="stat-label"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M14 14.8V4a2 2 0 0 0-4 0v10.8a4 4 0 1 0 4 0Z"/></svg>CPU Temp</div><div class="stat-value" id="temperature">--<small>°C</small></div><svg class="stat-spark" data-spark="temperature"></svg></div>
            </div>
          </div>
          <div id="hardware" class="tab-content"><div id="hardwareDiag">Loading...</div>
            <div style="margin-top:8px;"><button class="btn alt" onclick="rtcFromBrowser()">Set RTC from this browser's clock</button> <span id="rtcSetMsg" style="font-size:12px;color:var(--mut);"></span></div>
          </div>
          <div id="network" class="tab-content"><div id="networkDiag">Loading...</div></div>
            </div>
          </section>

          <section class="set-sec" id="setFleet">
            <header style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;"><div><h2>Fleet</h2></div><span class="res-toolbar-lab" id="fleetCount">--</span></header>
            <div>
          <div class="res-toolbar" style="justify-content:flex-end;">
            <button class="btn" type="button" id="fleetPingBtn" onclick="fleetPing()">Ping Nodes</button>
            <button class="btn alt" type="button" onclick="fleetClear()">Clear</button>
            <button class="btn alt privacy-toggle" type="button" onclick="togglePrivacy()"></button>
          </div>
          <div id="fleetList" class="res-list"></div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin:20px 0 0;padding-top:16px;border-top:1px solid var(--bord);">
            <h4 style="margin:0;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);">Other Mesh Radios</h4>
            <span class="res-toolbar-lab" id="fleetRadioCount">--</span>
          </div>
          <div id="fleetRadios" class="res-list" style="margin-top:12px;"></div>
            </div>
          </section>

          <section class="set-sec" id="setScan">
            <header><h2>Scanning</h2><p>Applies to every scan.</p></header>
            <div class="set-grp">
              <h3>Signal Filter</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="globalRssiSlider">RSSI filter</label><p>Drops weaker signals. Triangulation uses all.</p></div>
                  <div class="srow-c"><input type="range" id="globalRssiSlider" min="-128" max="-10" value="-95" oninput="document.getElementById('globalRssiValue').innerText = this.value + ' dBm'"><span id="globalRssiValue" class="srow-v">-95 dBm</span></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="rfEnv">RF environment</label><p>How signal strength maps to distance.</p></div>
                  <div class="srow-c">
                    <select id="rfEnv" onchange="saveRFEnv()">
                      <option value="0">Open sky, clear line of sight</option>
                      <option value="1">Suburban, light foliage</option>
                      <option value="2">Indoor, some walls</option>
                      <option value="3">Indoor dense, many partitions</option>
                      <option value="4">Industrial, heavy obstruction</option>
                    </select>
                  </div>
                </div>
                <div class="sfoot"><span class="sfoot-t">RF environment applies as soon as you pick it.</span><button class="btn primary" type="button" onclick="saveRFConfig()">Save</button></div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Distance Calibration</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="calNode">Node</label><p>This node or a mesh node. Remote nodes reply when done.</p></div>
                  <div class="srow-c"><select id="calNode" onfocus="fleetNodeOptions(this, 'This node')"><option value="">This node</option></select></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="calMac">Reference device</label><p>MAC of a device at a known distance. Listens for 30 s.</p></div>
                  <div class="srow-c"><input type="text" id="calMac" placeholder="AA:BB:CC:DD:EE:FF" maxlength="17" autocomplete="off"></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="calDist">Distance</label><p>0.5 to 100 m.</p></div>
                  <div class="srow-c"><input type="number" id="calDist" min="0.5" max="100" step="0.1" placeholder="meters"></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><b>This node</b><p id="calState" class="live">Not calibrated. Uses the RF environment setting.</p></div>
                  <div class="srow-c"><button class="btn alt" type="button" onclick="calReset()">Reset</button></div>
                </div>
                <div class="sfoot"><span class="sfoot-t">Calibration is kept after a reboot and saved to the SD card. Reset it when you move the node.</span><button class="btn primary" type="button" onclick="calStart()">Calibrate</button></div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Scan Timing</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="rfPreset">Profile</label><p>Presets set the timings below. Custom edits them.</p></div>
                  <div class="srow-c">
                    <select id="rfPreset" onchange="updateRFPresetUI()">
                      <option value="0">Relaxed</option>
                      <option value="1">Balanced (default)</option>
                      <option value="2">Aggressive</option>
                      <option value="3">Custom</option>
                    </select>
                  </div>
                </div>
                <div id="customRFSettings" style="display:block;">
                  <div class="srow">
                    <div class="srow-l"><label for="wifiChannelTime">Wi-Fi channel time</label><p>Time on each channel. 110 to 300 ms.</p></div>
                    <div class="srow-c"><input type="number" id="wifiChannelTime" class="num" min="110" max="300" value="160"><span class="srow-u">ms</span></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="wifiScanInterval">Wi-Fi scan interval</label><p>1000 to 10000 ms.</p></div>
                    <div class="srow-c"><input type="number" id="wifiScanInterval" class="num" min="1000" max="10000" value="3000"><span class="srow-u">ms</span></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="bleScanDuration">BLE scan duration</label><p>Pauses Wi-Fi capture. 1000 to 5000 ms.</p></div>
                    <div class="srow-c"><input type="number" id="bleScanDuration" class="num" min="1000" max="5000" value="2000"><span class="srow-u">ms</span></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="bleScanInterval">BLE scan interval</label><p>1000 to 10000 ms.</p></div>
                    <div class="srow-c"><input type="number" id="bleScanInterval" class="num" min="1000" max="10000" value="4000"><span class="srow-u">ms</span></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="wifiChannels">Wi-Fi channels</label><p>List or range: 1,6,11 or 1..13.</p></div>
                    <div class="srow-c"><input type="text" id="wifiChannels" placeholder="1..11" value="1..11"></div>
                  </div>
                </div>
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(                <div id="bandModeRow" style="display:none;">
                  <div class="srow">
                    <div class="srow-l"><label for="wifiBandMode">Band</label><p>One radio, one band at a time: 5 GHz channels are scanned in short dwells between AP beacons.</p></div>
                    <div class="srow-c">
                      <select id="wifiBandMode">
                        <option value="0">2.4 GHz</option>
                        <option value="1">5 GHz</option>
                        <option value="2">2.4 + 5 GHz</option>
                      </select>
                    </div>
                  </div>
                </div>
)HTML"
#endif
R"HTML(                <div class="sfoot"><span class="sfoot-t">A profile applies as soon as you pick it. Custom timings save with the button.</span><button class="btn primary" type="button" onclick="saveRFConfig()">Save</button></div>
              </div>
            </div>
          </section>

          <section class="set-sec" id="setMesh">
            <header><h2>Node &amp; Mesh</h2></header>
            <div class="set-grp">
              <h3>Identity</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="nodeId">Node ID</label><p>2 to 5 letters or digits. Mesh commands use it.</p></div>
                  <form id="nodeForm" class="srow-c" method="POST" action="/node-id" novalidate>
                    <input type="text" id="nodeId" name="id" minlength="2" maxlength="5" placeholder="AH01" pattern="^[A-Z0-9]{2,5}$" style="flex:1;text-transform:uppercase;">
                    <button class="btn alt" type="submit">Update</button>
                  </form>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="gpsManLat">Manual position</label><p>Overrides GPS position.</p><p id="gpsManState" class="live"></p></div>
                  <form id="gpsManForm" class="srow-c" method="POST" action="/gps-manual" novalidate>
                    <input type="text" id="gpsManLat" name="lat" inputmode="decimal" placeholder="Lat" aria-label="Latitude" style="flex:1;min-width:0;">
                    <input type="text" id="gpsManLon" name="lon" inputmode="decimal" placeholder="Lon" aria-label="Longitude" style="flex:1;min-width:0;">
                    <button class="btn alt" type="submit">Save</button>
                    <button class="btn" type="button" onclick="clearGpsManual()">Clear</button>
                  </form>
                </div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Mesh Radio</h3>
              <div class="set-box">
                <div class="srow tog">
                  <div class="srow-l"><label for="meshToggle">Mesh</label><p>Uses the attached mesh radio.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="meshToggle" onchange="toggleMesh()"><span class="dsw-s"></span></label></div>
                </div>
                <div id="meshControls" style="display:none;">
                  <div class="srow">
                    <div class="srow-l"><label for="hbEnabledCb">Status heartbeat</label><p>1 to 60 minutes.</p></div>
                    <div class="srow-c"><input type="number" id="hbIntervalInput" class="num" min="1" max="60" step="1" value="30" aria-label="Heartbeat interval in minutes" onchange="saveHbInterval()"><span class="srow-u">min</span><label class="dsw"><input type="checkbox" id="hbEnabledCb" onchange="toggleHb()"><span class="dsw-s"></span></label></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="meshcoreCb">MeshCore radio</label><p>Turn off for Meshtastic.</p></div>
                    <div class="srow-c"><label class="dsw"><input type="checkbox" id="meshcoreCb" onchange="toggleMeshcore()"><span class="dsw-s"></span></label></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="meshInterval">Alert send interval</label><p>Minimum gap between alerts. 1500 to 30000 ms.</p></div>
                    <div class="srow-c"><input type="number" id="meshInterval" class="num" min="1500" max="30000" step="100" value="3000" onchange="saveMeshInterval()"><span class="srow-u">ms</span></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><label for="meshDedupTtl">Repeat filter</label><p>Seconds before resending a MAC. 0 sends all.</p></div>
                    <div class="srow-c"><input type="number" id="meshDedupTtl" class="num" min="0" max="3600" step="30" value="300" onchange="saveDedupTtl()"><span class="srow-u">s</span></div>
                  </div>
                  <div class="srow tog">
                    <div class="srow-l"><label for="meshSessionDedup">Send only new devices</label><p>Sends each device once per session. Clear the cache to resend.</p></div>
                    <div class="srow-c"><label class="dsw"><input type="checkbox" id="meshSessionDedup" onchange="saveSessionDedup()"><span class="dsw-s"></span></label></div>
                  </div>
                  <div class="srow">
                    <div class="srow-l"><b>Sent-device cache</b><p id="dedupCacheInfo" class="live">Cache: 0 MACs tracked</p></div>
                    <div class="srow-c"><button class="btn alt" type="button" onclick="clearDedup()">Clear cache</button></div>
                  </div>
                  <div class="sfoot"><span class="sfoot-t">Switches apply at once. Numbers save when you leave the field.</span><span class="sfoot-b"><a class="btn alt" href="/mesh-test" data-ajax="true">Send test message</a><a class="btn alt" href="/gps" data-ajax="false">Show GPS</a></span></div>
                </div>
              </div>
            </div>
          </section>

          <section class="set-sec" id="setAp">
            <header><h2>Access Point</h2></header>
            <div class="set-grp">
              <h3>Wi-Fi Network</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="apSsid">Network name (SSID)</label><p>Up to 32 characters.</p></div>
                  <div class="srow-c"><input type="text" id="apSsid" maxlength="32" placeholder="Antihunter"></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="apPass">Password</label><p>Blank keeps it. 8 to 63 characters.</p></div>
                  <div class="srow-c"><input type="password" id="apPass" minlength="8" maxlength="63" placeholder="Unchanged"></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="apAuth">Security</label></div>
                  <div class="srow-c">
                    <select id="apAuth">
                      <option value="0">WPA2/WPA3 (default)</option>
                      <option value="1">WPA2 only</option>
                    </select>
                  </div>
                </div>
                <div class="srow tog">
                  <div class="srow-l"><label for="apHidden">Hidden network</label><p>Hides the network name. Clients must type it.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="apHidden" value="1"><span class="dsw-s"></span></label></div>
                </div>
                <div class="srow tog">
                  <div class="srow-l"><label for="apReach">Joinable during scans</label><p>Phones can join while a scan runs. Scans hear less.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="apReach" value="1" checked><span class="dsw-s"></span></label></div>
                </div>
                <div class="sfoot"><button class="btn primary" type="button" onclick="saveWiFiConfig()">Save Wi-Fi settings</button></div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Web Login</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="webPassCur">Current web password</label><p>Required to save. Until set, it is the Wi-Fi password.</p></div>
                  <div class="srow-c"><input type="password" id="webPassCur" maxlength="63"></div>
                </div>
                <div class="srow tog">
                  <div class="srow-l"><label for="webAuth">Require login</label><p>User name admin. When off, anyone on this Wi-Fi gets in.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="webAuth" onchange="saveWebAuth()"><span class="dsw-s"></span></label></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="webPass">New web password</label><p>8 to 63 characters, no colon.</p></div>
                  <div class="srow-c"><input type="password" id="webPass" minlength="8" maxlength="63" placeholder="Same as the Wi-Fi password until set"></div>
                </div>
                <div class="sfoot"><span class="sfoot-t">Require login applies as soon as you switch it.</span><button class="btn primary" type="button" onclick="saveWebPass()">Save web password</button></div>
              </div>
            </div>
          </section>

          <section class="set-sec" id="setSensors">
            <header><h2>Sensors &amp; Power</h2></header>
            <div class="set-grp">
              <h3>Vibration Sensor</h3>
              <div class="set-box">
                <div class="srow tog">
                  <div class="srow-l"><label for="vibToggle">Mesh alert</label><p>Alerts the mesh on vibration. Applies at once.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="vibToggle" onchange="toggleVibration()"><span class="dsw-s"></span></label></div>
                </div>
                <div class="srow tog">
                  <div class="srow-l"><label for="vibScanEn">Scan on vibration</label></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="vibScanEn"><span class="dsw-s"></span></label></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="vibScanMode">Scan to run</label></div>
                  <div class="srow-c">
                    <select id="vibScanMode">
                      <option value="0">None</option>
                      <option value="1">All-device scan</option>
                      <option value="2">Probe-request detect</option>
                      <option value="3">Randomized-MAC detect</option>
                      <option value="4">List scan (targets)</option>
                      <option value="5">Drone / Remote ID</option>
                      <option value="6">Deauth (blue team)</option>
                      <option value="7">Baseline anomaly</option>
                      <option value="8">Packet capture</option>
                    </select>
                  </div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="vibScanDur">Duration</label><p>0 runs until stopped. Packet capture needs a duration.</p></div>
                  <div class="srow-c"><input type="number" id="vibScanDur" class="num" min="0" max="65535" value="60"><span class="srow-u">s</span></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="vibScanCd">Cooldown</label><p>Gap between scans. 5 to 86400 s.</p></div>
                  <div class="srow-c"><input type="number" id="vibScanCd" class="num" min="5" max="86400" value="60"><span class="srow-u">s</span></div>
                </div>
                <div class="srow tog">
                  <div class="srow-l"><label for="vibScanPre">Interrupt scheduled scans</label><p>Pauses a scheduled scan. It resumes after.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="vibScanPre"><span class="dsw-s"></span></label></div>
                </div>
                <div class="sfoot"><span class="sfoot-t">Skipped during another scan or battery saver.</span><button class="btn primary" type="button" onclick="saveVibScanConfig()">Save</button></div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Battery Saver</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><b>Status</b><p>Stops scanning and sends only heartbeats. Web UI and mesh stay on.</p></div>
                  <div class="srow-c"><span id="batterySaverStatus" class="set-pill srow-v">INACTIVE</span></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="batterySaverInterval">Heartbeat interval</label><p>While battery saver is on.</p></div>
                  <div class="srow-c">
                    <select id="batterySaverInterval">
                      <option value="1">1 minute</option>
                      <option value="2">2 minutes</option>
                      <option value="5">5 minutes</option>
                      <option value="10">10 minutes</option>
                      <option value="15">15 minutes</option>
                      <option value="30" selected>30 minutes</option>
                    </select>
                  </div>
                </div>
                <div class="sfoot"><span class="sfoot-b"><button class="btn alt" type="button" onclick="disableBatterySaver()">Disable</button><button class="btn primary" type="button" onclick="enableBatterySaver()">Enable battery saver</button></span></div>
              </div>
            </div>
          </section>

          <section class="set-sec" id="setStorage">
            <header><h2>Storage</h2></header>
            <div class="set-grp">
              <h3>SD Card</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><b>Status</b></div>
                  <div class="srow-c"><span id="sdRepairState" class="srow-v"></span></div>
                </div>
                <div class="srow tog">
                  <div class="srow-l"><label for="sdAutoRepair">Rebuild an unmountable card</label><p class="live">Reformats a card that won't mount. Erases it.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="sdAutoRepair" onchange="saveSdAutoRepair()"><span class="dsw-s"></span></label></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><b>Repair now</b><p>Remounts now. Erases only if every mount fails.</p></div>
                  <div class="srow-c"><button class="btn alt" type="button" onclick="sdRepairNow()">Repair now</button></div>
                </div>
              </div>
            </div>
          </section>

          <section class="set-sec" id="setLook">
            <header><h2>Appearance</h2><p>Saved in this browser only.</p></header>
            <div class="set-grp">
              <h3>Theme</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="themeSel">Theme</label><p>Dark theme for the header toggle.</p></div>
                  <div class="srow-c">
                    <select id="themeSel" onchange="ahSetTheme(this.value)">
                      <option value="paper">Paper dark (default)</option>
                      <option value="blue">Blue dark</option>
                      <option value="light">Light</option>
                    </select>
                  </div>
                </div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Accent Colors</h3>
              <div class="set-box">
                <div class="srow">
                  <div class="srow-l"><label for="dangSchemeSel">Stop and clear buttons</label><p>STOP, the wipe buttons, Clear, error toasts and danger badges.</p></div>
                  <div class="srow-c">
                    <select id="dangSchemeSel" onchange="ahSetScheme('dangScheme',this.value)">
                      <option value="default">Default (matches the theme)</option>
                      <option value="magenta">Magenta</option>
                      <option value="orange">Signal Orange</option>
                      <option value="cyan">Electric Cyan</option>
                      <option value="lime">Acid Lime</option>
                    </select>
                  </div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="sentSchemeSel">Sentinel and movement</label><p>The Sentinel tab header, the active-alert strip, and the movement hit color.</p></div>
                  <div class="srow-c">
                    <select id="sentSchemeSel" onchange="ahSetScheme('sentScheme',this.value)">
                      <option value="default">Default (matches the theme)</option>
                      <option value="violet">Violet</option>
                      <option value="teal">Teal</option>
                      <option value="copper">Copper</option>
                      <option value="steel">Steel</option>
                      <option value="ice">Ice Blue</option>
                    </select>
                  </div>
                </div>
                <div class="srow">
                  <div class="srow-l"><b>Preview</b></div>
                  <div class="srow-c"><span class="btn danger" style="padding:7px 14px;font-size:12px;">STOP</span><span class="res-badge danger">Deauth</span><span style="background:var(--sent-alert-bg);border:1px solid var(--sent-alert-bord);border-radius:6px;padding:6px 10px;font-size:12px;color:var(--txt);">Sentinel alert strip</span></div>
                </div>
              </div>
            </div>
          </section>

          <section class="set-sec" id="setDanger">
            <header><h2 class="dz">Danger Zone</h2><p class="live">Erases data. No recovery.</p></header>
            <div class="set-grp">
              <h3>Erase Key and Wipe</h3>
              <div class="set-box dz">
                <div class="srow">
                  <div class="srow-l"><b>Status</b></div>
                  <div class="srow-c"><span class="psk-badge unset" id="erasePskBadge">CHECKING...</span><span class="psk-badge tamper" id="eraseStateBadge" style="display:none">IDLE</span></div>
                </div>
                <div class="srow" id="eraseGenRow" style="display:none">
                  <div class="srow-l"><b>Your erase key</b><p>Made on first boot. Write it down. Hidden once changed.</p></div>
                  <div class="srow-c"><code id="eraseGenKey" style="font-size:15px;user-select:all;"></code></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="erasePskCur">Current key</label></div>
                  <div class="srow-c"><input type="password" id="erasePskCur" placeholder="current key" autocomplete="off"></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="eraseNewPsk">New erase key</label><p>8 to 64 characters, no colon.</p></div>
                  <div class="srow-c"><input type="password" id="eraseNewPsk" placeholder="new key" autocomplete="off" style="flex:1;"><button class="btn alt" type="button" id="eraseKeyBtn" onclick="changeErasePsk()">Change key</button></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="eraseConfirm">Erase key</label><p>Needed to wipe or save auto-erase.</p></div>
                  <div class="srow-c"><input type="password" id="eraseConfirm" placeholder="erase key" autocomplete="off"></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><b>Wipe now</b><p>Wipes the node's data. Needs the erase key.</p></div>
                  <div class="srow-c"><button class="btn danger" type="button" onclick="requestErase()">Wipe now</button><button class="btn alt" type="button" onclick="cancelErase()" id="eraseAbortBtn" style="display:none">Abort tamper countdown</button></div>
                </div>
                <div id="eraseStatus" class="srow-msg" style="display:none;"></div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Auto-Erase on Tampering</h3>
              <div class="set-box dz">
                <div class="srow tog">
                  <div class="srow-l"><label for="autoEraseEnabled">Auto-erase</label><p class="live">Wipes after tampering and the countdown. Applies on Save.</p></div>
                  <div class="srow-c"><label class="dsw"><input type="checkbox" id="autoEraseEnabled"><span class="dsw-s"></span></label></div>
                </div>
                <div class="srow field-row" data-field="setupDelay">
                  <div class="srow-l"><b>Setup period</b><p>Delay before tamper detection arms.</p></div>
                  <div class="srow-c">
                    <div class="chip-row">
                      <span class="chip" data-value="30000">30s</span>
                      <span class="chip" data-value="60000">1m</span>
                      <span class="chip active" data-value="120000">2m</span>
                      <span class="chip" data-value="300000">5m</span>
                      <span class="chip" data-value="600000">10m</span>
                    </div>
                  </div>
                </div>
                <div class="srow field-row" data-field="autoEraseDelay">
                  <div class="srow-l"><b>Erase countdown</b><p>Time to cancel after tampering.</p></div>
                  <div class="srow-c">
                    <div class="chip-row">
                      <span class="chip" data-value="10000">10s</span>
                      <span class="chip active" data-value="30000">30s</span>
                      <span class="chip" data-value="60000">1m</span>
                      <span class="chip" data-value="120000">2m</span>
                      <span class="chip" data-value="300000">5m</span>
                    </div>
                  </div>
                </div>
                <div class="srow field-row" data-field="autoEraseCooldown">
                  <div class="srow-l"><b>Trigger cooldown</b><p>Gap before the next erase trigger.</p></div>
                  <div class="srow-c">
                    <div class="chip-row">
                      <span class="chip" data-value="60000">1m</span>
                      <span class="chip active" data-value="300000">5m</span>
                      <span class="chip" data-value="600000">10m</span>
                      <span class="chip" data-value="1800000">30m</span>
                      <span class="chip" data-value="3600000">1h</span>
                    </div>
                  </div>
                </div>
                <div class="srow field-row" data-field="vibrationsRequired">
                  <div class="srow-l"><b>Vibrations required</b><p>Vibrations in the window that mean tampering.</p></div>
                  <div class="srow-c">
                    <div class="chip-row">
                      <span class="chip" data-value="2">2</span>
                      <span class="chip active" data-value="3">3</span>
                      <span class="chip" data-value="4">4</span>
                      <span class="chip" data-value="5">5</span>
                    </div>
                  </div>
                </div>
                <div class="srow field-row" data-field="detectionWindow">
                  <div class="srow-l"><b>Detection window</b><p>Span for counting vibrations.</p></div>
                  <div class="srow-c">
                    <div class="chip-row">
                      <span class="chip" data-value="5000">5s</span>
                      <span class="chip" data-value="10000">10s</span>
                      <span class="chip active" data-value="20000">20s</span>
                      <span class="chip" data-value="30000">30s</span>
                      <span class="chip" data-value="60000">1m</span>
                    </div>
                  </div>
                </div>
                <div class="sfoot"><span class="sfoot-t live"><span id="autoEraseStatus">DISABLED</span></span><button class="btn primary" type="button" onclick="saveAutoEraseConfig()">Save</button></div>
              </div>
            </div>
            <div class="set-grp">
              <h3>Factory Reset</h3>
              <div class="set-box dz">
                <div class="srow">
                  <div class="srow-l"><label for="factoryResetTier">What to reset</label><p id="factoryResetScopeHint">Erases all SD data and all settings. The node reboots.</p></div>
                  <div class="srow-c">
                    <select id="factoryResetTier" onchange="updateFactoryResetTier()">
                      <option value="full">Full reset: data and settings</option>
                      <option value="config">Settings only, keep captured data</option>
                      <option value="data">Data only, keep settings</option>
                    </select>
                  </div>
                </div>
                <div class="srow">
                  <div class="srow-l"><b>What a full reset clears</b><p>
            Removes: device and probe lists, probe, deauth, drone and vibration logs, baseline, system log, Sentinel incidents and state, randomized-MAC identities.<br>
            Resets to defaults: Wi-Fi login, node ID, targets, allowlist, and RF, mesh and auto-erase settings.</p></div>
                </div>
                <div class="srow">
                  <div class="srow-l"><label for="factoryWipeConfirm">Erase key</label></div>
                  <div class="srow-c"><input type="text" id="factoryWipeConfirm" placeholder="erase key" autocomplete="off" style="flex:1;"><button class="btn danger" type="button" id="factoryWipeBtn" onclick="requestFactoryWipe()">Wipe everything</button></div>
                </div>
                <div id="factoryWipeStatus" class="srow-msg" style="display:none;"></div>
              </div>
            </div>
          </section>

        </div>
      </div>

      </div>

      <div class="page-tab" id="page-data">
      <style>
        .dn-wrap{display:flex;flex-wrap:nowrap;align-items:flex-start;gap:24px}
        .dn-nav{flex:0 1 210px;min-width:190px;display:flex;flex-direction:column;gap:2px}
        .dn-navh{padding:0 10px 8px;font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--mut)}
        .dn-nav button{display:flex;align-items:center;gap:10px;width:100%;min-height:40px;padding:0 10px;border:0;border-radius:6px;background:transparent;color:var(--mut);font-size:14px;font-weight:500;text-align:left;cursor:pointer}
        .dn-nav button:hover{color:var(--txt)}
        .dn-nav button.active{background:var(--surf2,var(--accbg));color:var(--txt);box-shadow:inset 3px 0 0 var(--acc)}
        .dn-main{flex:1 1 0;min-width:0;display:flex;flex-direction:column;gap:16px}
        .dn-main h2{margin:0 0 6px;font-size:22px;font-weight:600;color:var(--txt)}
        .dn-desc{margin:0;color:var(--mut)}
        .dn-tiles{display:flex;flex-wrap:wrap;gap:10px}
        .dn-tiles:empty{display:none}
        .dn-tile{flex:1 1 110px;border:1px solid var(--bord);border-radius:8px;background:var(--surf);padding:12px 16px;min-width:0}
        .dn-tile small{display:block;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--mut)}
        .dn-tile div{margin-top:4px;font:500 18px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--txt);overflow-wrap:break-word}
        .dn-tile.sm{flex:1.4 1 150px}
        .dn-tile.sm div,.dn-tile.wide div{font-size:14px;line-height:1.5}
        .dn-tile.wide{flex:2 1 210px}
        .dn-tile.wide b{font-weight:600;color:var(--mut)}
        .dn-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
        .dn-bar input[type=text]{flex:1 1 220px;min-width:0}
        .dn-bar select{width:auto}
        .dn-box{border:1px solid var(--bord);border-radius:8px;background:var(--surf)}
        .dn-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px 24px;padding:14px 20px;border-top:1px solid var(--bord)}
        .dn-row:first-child{border-top:0}
        .dn-row b{display:block;font-weight:500;color:var(--txt)}
        .dn-row p{margin:4px 0 0;font-size:13px;color:var(--mut)}
        .dn-foot{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:12px 20px;border-top:1px solid var(--bord);font-size:13px;color:var(--mut)}
        .dn-main h3{margin:0 0 10px;font-size:14px;font-weight:600;color:var(--txt)}
        @media (max-width:720px){.dn-wrap{gap:14px;flex-wrap:wrap}.dn-wrap>.dn-main{flex:1 1 100%}.dn-nav{display:none}}
      </style>
      <div class="dn-wrap">
        <nav class="dn-nav" id="dataNav" aria-label="Datasets">
          <div class="dn-navh">Datasets</div>
          <button type="button" data-ds="devicedb" onclick="dataPick('devicedb')">All Devices</button>
          <button type="button" data-ds="probedb" onclick="dataPick('probedb')">Probe Devices</button>
          <button type="button" data-ds="probes" onclick="dataPick('probes')">Probe Events</button>
          <button type="button" data-ds="deauth" onclick="dataPick('deauth')">Deauth Attacks</button>
          <button type="button" data-ds="drones" onclick="dataPick('drones')">Drone Detections</button>
          <button type="button" data-ds="vibrations" onclick="dataPick('vibrations')">Vibration Events</button>
          <button type="button" data-ds="baseline" onclick="dataPick('baseline')">Baseline Stats</button>
          <button type="button" data-ds="syslog" onclick="dataPick('syslog')">System Log</button>
)HTML"
#if AH_SENTINEL
R"HTML(
          <button type="button" data-ds="incidents" onclick="dataPick('incidents')">Sentinel Incidents</button>
)HTML"
#endif
R"HTML(
          <div class="dn-navh" style="padding-top:18px;">Collect</div>
          <button type="button" data-ds="campaigns" onclick="dataPick('campaigns')">Campaigns</button>
          <div class="dn-navh" style="padding-top:18px;">Manage</div>
          <button type="button" id="dataClearAll" onclick="clearAllData()" style="color:var(--dang);">Clear All Data</button>
        </nav>
        <div class="dn-main">
        <div id="dataView" class="dn-main" style="flex:none;">
        <div><div style="display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:8px 16px;"><h2 id="dataTitle">All Devices</h2><span id="dataTzLbl" style="font:500 12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mut);">Times shown in UTC</span></div><p class="dn-desc" id="dataDesc"></p></div>
        <div id="dataSummary" class="dn-tiles"></div>
        <div class="dn-bar">
          <select id="dataSet" onchange="loadDataSet()" aria-label="Dataset" style="display:none;">
            <option value="devicedb">All Discovered Devices</option>
            <option value="probedb">Probe Devices</option>
            <option value="probes">Probe Events</option>
            <option value="deauth">Deauth Attacks</option>
            <option value="drones">Drone Detections</option>
            <option value="vibrations">Vibration Events</option>
            <option value="baseline">Baseline Stats</option>
            <option value="syslog">System Log</option>
            <option value="incidents">Sentinel Incidents</option>
          </select>
          <input type="text" id="dataSearch" placeholder="Filter rows" aria-label="Filter rows" oninput="onDataSearch()">
          <select id="dataRangeSel" aria-label="Time range" onchange="onDataRangeSel(this.value)"><option value="">All</option><option value="3600">Last hour</option><option value="86400">Last 24 hours</option></select>
          <div class="tb-acts">
            <button class="btn alt" onclick="loadDataSet()" title="Refresh">Refresh</button>
            <a class="btn alt" id="dataExport" download>Export</a>
            <button class="btn danger" id="dataClear" onclick="clearDataSet()">Clear dataset</button>
            <button class="btn alt privacy-toggle" id="dataPriv" type="button" onclick="togglePrivacy()"></button>
          </div>
        </div>
        <div class="dn-box">
          <div id="dataArea" style="overflow-x:auto;">
            <div class="data-empty">Select a dataset to view.</div>
          </div>
          <div class="data-pager dn-foot" id="dataPager" style="display:none;">
            <span id="dataPageInfo">--</span>
            <span style="display:flex;gap:8px;"><button class="btn alt" onclick="dataPagePrev()" id="dataPrevBtn">Previous</button><button class="btn alt" onclick="dataPageNext()" id="dataNextBtn">Next</button></span>
          </div>
        </div>
        </div>
        <div id="campView" class="dn-main" style="flex:none;display:none;">
          <div><h2>Campaigns</h2><p class="dn-desc">Tags what the chosen nodes log between Start and Stop.</p></div>
          <section>
            <h3>New Campaign</h3>
            <div class="dn-box">
              <div class="dn-row"><b>Name</b><input type="text" id="campName" aria-label="Campaign name" maxlength="23" placeholder="Campaign name" style="max-width:280px;"></div>
              <div class="dn-row"><div><b>Nodes</b><p>Nodes that record. Alone, only this node records.</p></div><div id="campNodes" style="display:none;flex-direction:column;align-items:flex-end;gap:6px;font-size:13px;"></div></div>
              <div class="dn-foot"><span id="campState"></span><span style="display:flex;gap:8px;"><button class="btn alt" onclick="fleetCampaign(false)">Stop campaign</button><button class="btn primary" onclick="fleetCampaign(true)">Start campaign</button></span></div>
            </div>
          </section>
          <section>
            <h3>Export a Campaign</h3>
            <div class="dn-box">
              <div class="dn-row"><b>Campaign</b><select id="dataCampaign" onchange="onDataCampaign()" aria-label="Data campaign" style="max-width:280px;"><option value="">All time</option></select></div>
              <div class="dn-row"><b>From</b><input type="datetime-local" id="dataFrom" aria-label="From date" step="1" onchange="onDataRange()" style="max-width:240px;"></div>
              <div class="dn-row"><b>To</b><input type="datetime-local" id="dataTo" aria-label="To date" step="1" onchange="onDataRange()" style="max-width:240px;"></div>
              <div class="dn-foot"><span data-info>The campaign and dates also filter every dataset.</span><button class="btn alt" id="campExport" onclick="campExport()" disabled title="Download every dataset's rows for the selected campaign">Export campaign</button></div>
            </div>
          </section>
        </div>
        </div>
      </div>
      </div>

      <!-- ===== DETECT TAB ===== -->
      <div class="page-tab" id="page-detect">
        <style>
          #page-detect .sev{display:inline-block;padding:1px 7px;border-radius:999px;font-size:10px;font-weight:700;letter-spacing:.3px;text-transform:uppercase;margin-right:6px;vertical-align:middle}
          #page-detect .sev.crit{background:#7f1d1d;color:#fff}
          #page-detect .sev.high{background:#ea580c;color:#fff}
          #page-detect .sev.med{background:#ca8a04;color:#fff}
          #page-detect .sev.info{background:#334155;color:#cbd5e1}
          #page-detect .card.hidden{display:none}
          #page-detect details>summary{cursor:pointer;font-weight:bold;color:var(--acc);margin-bottom:8px;list-style:none}
          #page-detect details>summary::-webkit-details-marker{display:none}
          #page-detect details>summary>span:first-child{display:inline-block;width:10px;transition:transform .15s}
          #page-detect details[open]>summary>span:first-child{transform:rotate(90deg)}
          #page-detect .num{font-family:monospace;color:var(--acc);font-weight:700}
          #page-detect .log-pre{max-height:240px;overflow:auto;font-size:15px;background:var(--surf2,rgba(0,0,0,.15));color:var(--txt);padding:8px;border:1px solid var(--bord);border-radius:4px;white-space:pre-wrap;word-break:break-all;margin:6px 0}
          #page-detect input[type=number],#page-detect input[type=text]{padding:4px 8px;font-size:12px}
          #det-filter{flex:1;min-width:180px;max-width:400px}
          #det-banner{display:none;background:var(--sent-alert-bg);border:1px solid var(--sent-alert-bord);border-radius:6px;padding:8px 10px;margin-bottom:10px}
          #det-banner.show{display:block}
          #det-banner .bn-row{display:flex;gap:10px;align-items:center;font-size:14px;padding:6px 0;min-height:44px;cursor:pointer}
          #det-banner .bn-row:hover{background:rgba(255,255,255,0.04)}
          #det-banner .bn-when{display:block;color:var(--mut);font-size:12px}
          #det-banner .bn-msg{flex:1;color:var(--txt)}
          #det-banner .bn-go{color:var(--acc);border:2px solid var(--acc);border-radius:8px;padding:10px 14px;font-weight:600}
          .det-chips{display:flex;gap:6px;flex-wrap:wrap}
          .det-chip{padding:3px 10px;border-radius:999px;font-size:11px;font-weight:600;cursor:pointer;border:1px solid transparent;user-select:none;text-transform:uppercase;letter-spacing:.3px}
          .det-chip.all{background:var(--accbg);color:var(--mut);border-color:var(--bord)}
          .det-chip.crit{background:rgba(239,68,68,.12);color:#ef4444;border-color:rgba(239,68,68,.45)}
          .det-chip.high{background:rgba(249,115,22,.12);color:#f97316;border-color:rgba(249,115,22,.45)}
          .det-chip.med{background:rgba(234,179,8,.14);color:#ca8a04;border-color:rgba(234,179,8,.45)}
          .det-chip.info{background:rgba(14,165,233,.12);color:#0ea5e9;border-color:rgba(14,165,233,.45)}
          .det-chip.firing{box-shadow:0 0 0 2px rgba(255,255,255,.15) inset}
          .det-chip.off{opacity:.35}
          #page-detect table.dt{width:100%;border-collapse:collapse;font-size:15px;margin:8px 0}
          #page-detect table.dt th{text-align:left;padding:8px 10px;color:var(--mut);font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--bord);cursor:pointer;user-select:none;white-space:nowrap}
          #page-detect table.dt th:hover{color:var(--acc)}
          #page-detect table.dt td{padding:8px 10px;border-bottom:1px solid var(--bord);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--txt);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:260px}
          #page-detect table.dt tr:hover td{background:var(--accbg)}
          #page-detect table.dt .empty{color:var(--mut);font-style:italic;text-align:center;padding:18px}
          .det-quick{display:flex;gap:4px;flex-wrap:wrap;margin-bottom:4px}
          .det-quick button{padding:8px 16px;font-size:13px;min-height:44px;line-height:1.4}
          #det-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:12px;align-items:start}
          #det-grid>.card{margin:0}
          #det-grid>.card[data-key="analysis"],#det-grid>.card[data-key="events"]{grid-column:1/-1}
          #det-grid .log-pre{max-height:180px}
          .mc-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
          .mc-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:2px 20px}
          .mc-item{display:flex;align-items:center;gap:10px;padding:6px 0;margin:0;font-size:13px;font-weight:400;text-transform:none;color:var(--txt);cursor:pointer}
          .mc-thr{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px 20px;align-items:end}
          .mc-thr label{display:block;font-size:12px;font-weight:500;text-transform:none;color:var(--mut);margin:0 0 4px}
          .mc-foot{display:flex;justify-content:flex-end;margin-top:10px}
          @media (max-width:720px){#det-grid{grid-template-columns:1fr}}
        </style>

        <div class="sn-bar">
          <div class="sn-state"><span class="sn-dot" id="snDot"></span><div><div class="sn-title">Sentinel: <span id="sentStatus2">--</span></div><div class="sn-sub" id="dos-mode-desc"></div></div></div>
          <div class="sn-acts"><button id="sentToggleBtn" class="btn primary" onclick="sentinelToggleHdr()">Start Sentinel</button></div>
        </div>

        <div id="det-banner"><div style="font-size:10px;color:#fca5a5;font-weight:700;text-transform:uppercase;letter-spacing:.4px;margin-bottom:4px">Detected in the last 5 minutes</div><div id="det-banner-body"></div></div>

        <div class="sn-wrap">
        <nav id="det-tabs" class="sn-nav" aria-label="Sentinel sections">
          <div class="sn-navh">Sentinel</div>
          <button data-dtab="overview" class="dtab active" onclick="detSetTab('overview')"><span>Overview</span></button>
          <button data-dtab="detectors" class="dtab" onclick="detSetTab('detectors')"><span>Detectors</span><span class="sn-badge" id="snBadgeDet"></span></button>
          <button data-dtab="response" class="dtab" onclick="detSetTab('response')"><span>Attack Response</span></button>
          <button data-dtab="mesh" class="dtab" onclick="detSetTab('mesh')"><span>Mesh &amp; Thresholds</span></button>
          <button data-dtab="activity" class="dtab" onclick="detSetTab('activity')"><span>Activity</span></button>
          <button data-dtab="incidents" class="dtab" onclick="detSetTab('incidents')"><span>Incidents</span><span class="sn-badge hot" id="snBadgeInc"></span></button>
        </nav>
        <div class="sn-main">
        <style>
          .sn-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;border:1px solid var(--bord);border-radius:8px;background:var(--surf);margin-bottom:14px}
          .sn-state{display:flex;align-items:center;gap:12px}
          .sn-dot{width:8px;height:8px;border-radius:50%;background:var(--mut);flex-shrink:0}
          .sn-title{font-size:15px;font-weight:600;color:var(--txt)}
          .sn-sub{font-size:13px;color:var(--mut)}
          .sn-sub:empty{display:none}
          .sn-acts{display:flex;gap:8px;flex-wrap:wrap}
          .sn-wrap{display:flex;flex-wrap:nowrap;align-items:flex-start;gap:24px}
          .sn-nav{flex:0 1 210px;min-width:190px;display:flex;flex-direction:column;gap:2px}
          .sn-navh{padding:0 10px 8px;font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--mut)}
          #det-tabs button.dtab{display:flex;align-items:center;justify-content:space-between;gap:10px;width:100%;min-height:40px;padding:0 10px;border:0;border-radius:6px;background:transparent;color:var(--mut);font-size:14px;font-weight:500;text-align:left;cursor:pointer}
          #det-tabs button.dtab:hover{color:var(--txt)}
          #det-tabs button.dtab.active{background:var(--surf2,var(--accbg));color:var(--txt);box-shadow:inset 3px 0 0 var(--acc)}
          .sn-badge{font-family:ui-monospace,monospace;font-size:12px;color:var(--mut)}
          .sn-badge.hot{color:var(--dang)}
          .sn-main{flex:1 1 0;min-width:0}
          .sn-row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px 24px;padding:10px 0;border-top:1px solid var(--bord)}
          .sn-row:first-child{border-top:0}
          .sn-row b{display:block;font-weight:500;color:var(--txt)}
          .sn-row p{margin:4px 0 0;font-size:13px;color:var(--mut)}
          @media (max-width:720px){.sn-wrap{flex-wrap:wrap}.sn-main{flex:1 1 100%}.sn-nav{display:none}}
          .stat-grid.det-stats{grid-template-columns:repeat(5,1fr)}
          @media (max-width:720px){.stat-grid.det-stats{grid-template-columns:repeat(3,1fr)}}
          .dtab-hidden{display:none !important;}
          .det-empty-hidden{display:none !important;}
          .drow-head,.drow{display:grid;grid-template-columns:10px 1fr 48px 52px 44px;gap:12px;align-items:center;}
          .drow-head{padding:2px 12px 8px;font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);border-bottom:1px solid var(--bord);}
          .drow-head .rh-r{text-align:right;}
          .drow{padding:10px 12px;border-radius:8px;transition:background .15s;}
          .drow+.drow{margin-top:2px;}
          .drow:hover{background:var(--accbg);}
          .drow-dot{width:8px;height:8px;border-radius:50%;background:var(--mut);opacity:.35;}
          .drow.on .drow-dot{background:var(--succ);opacity:.9;}
          .drow.fire .drow-dot{background:var(--dang);opacity:1;box-shadow:0 0 8px var(--dang);}
          .drow-name{font-size:14px;color:var(--txt);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
          .drow:not(.on) .drow-name{color:var(--mut);}
          .drow-hits{font-size:13px;font-weight:700;color:var(--mut);text-align:right;}
          .drow-hits.hot{color:var(--dang);}
          .drow-last{font-size:12px;color:var(--mut);text-align:right;}
          .drow-ctrl{justify-self:end;}
          .don-pill{font-size:9px;font-weight:700;letter-spacing:.05em;padding:3px 7px;border-radius:10px;background:var(--accbg);color:var(--succ);border:1px solid var(--bord);}
          .sa-chip{cursor:pointer;font-size:11px;font-weight:600;padding:4px 10px;border-radius:999px;border:1px solid transparent;transition:all .15s;white-space:nowrap;}
          .sa-chip:hover{filter:brightness(1.2);}
          .sa-wrap{max-height:62vh;overflow:auto;border:1px solid var(--bord);border-radius:10px;}
          .sa-tbl{width:100%;border-collapse:collapse;font-size:15px;}
          .sa-tbl th{position:sticky;top:0;z-index:1;text-align:left;padding:9px 12px;font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);background:var(--surf);backdrop-filter:blur(8px);border-bottom:1px solid var(--bord);}
          .sa-tbl td{padding:9px 12px;border-bottom:1px solid var(--bord);vertical-align:middle;}
          .sa-tbl tr:last-child td{border-bottom:none;}
          .sa-tbl tbody tr:hover{background:var(--accbg);}
          .sa-pill{display:inline-block;font-size:10px;font-weight:700;letter-spacing:.04em;padding:3px 9px;border-radius:6px;}
          .sa-crit{background:rgba(244,63,94,.16);color:#fb7185;}
          .sa-high{background:rgba(249,115,22,.16);color:#fb923c;}
          .sa-med{background:rgba(234,179,8,.15);color:#facc15;}
          .sa-info{background:rgba(56,189,248,.14);color:#38bdf8;}
          .sa-type{font-weight:600;color:var(--txt);}
          .sa-mac{font-family:ui-monospace,monospace;font-size:15px;font-weight:700;color:var(--txt);}
          .sa-detail{font-family:ui-monospace,monospace;font-size:15px;color:var(--txt);opacity:.8;}
          .sa-ev{margin-top:4px;font-size:12px;color:var(--mut);white-space:normal;word-break:break-word;}
          .sa-when{font-size:12px;color:var(--mut);white-space:nowrap;}
          .sa-node{font-size:15px;font-weight:700;color:var(--txt);border:1px solid var(--bord);border-radius:5px;padding:2px 7px;white-space:nowrap;}
          .dpill{display:inline-block;font-size:9px;font-weight:700;padding:1px 6px;border-radius:3px;letter-spacing:.4px;text-transform:uppercase;margin-left:6px;vertical-align:middle;}
          .dpill.verify{background:rgba(34,197,94,.18);color:#86efac;border:1px solid #16a34a;}
          .dpill.unver{background:rgba(234,179,8,.15);color:#fde047;border:1px solid #ca8a04;}
          .dpill.off{background:rgba(156,163,175,.12);color:#9ca3af;border:1px solid #4b5563;}
          .dpill.fire{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid #dc2626;animation:dpulse 1.2s ease-in-out infinite;}
          @keyframes dpulse{0%,100%{opacity:1}50%{opacity:.45}}
        </style>

        <div class="card" data-key="listen">
          <h3>Listening</h3>
          <div class="sn-row">
            <div><b>Radio</b><p>Defend watches this node's channel. Scan covers more, with gaps. Boots in Defend.</p></div>
            <div style="display:flex;gap:0;border:1px solid var(--bord);border-radius:6px;overflow:hidden;">
              <button id="dos-mode-defend" class="btn" style="border-radius:0;margin:0;" onclick="detScanMode(false)">Defend this AP</button>
              <button id="dos-mode-scan" class="btn alt" style="border-radius:0;margin:0;" onclick="detScanMode(true)">Scan all channels</button>
            </div>
          </div>
          <div class="sn-row">
            <div><b>Start on boot</b></div>
            <label class="dsw"><input type="checkbox" id="sentBootChk" onchange="sentinelSetBoot(this.checked)"><span class="dsw-s"></span></label>
          </div>
        </div>

        <div class="card" data-key="overview">
          <div class="card-header" onclick="toggleCollapse('detOverviewCard')">
            <h3>This Session</h3>
            <span class="collapse-icon open" id="detOverviewCardIcon">▶</span>
          </div>
          <div class="card-body" id="detOverviewCardBody">
            <div class="stat-grid det-stats" style="display:grid;gap:8px;margin-bottom:10px;">
              <div class="stat" data-cfg="always"><div class="stat-label">Deauth Flood</div><div class="stat-value" id="d-dauth">0</div></div>
              <div class="stat" data-cfg="pmkid"><div class="stat-label">PMKID</div><div class="stat-value" id="d-pmkid">0</div></div>
              <div class="stat" data-cfg="eviltwin"><div class="stat-label">Evil Twin</div><div class="stat-value" id="d-et">0</div></div>
              <div class="stat" data-cfg="ssid_confusion"><div class="stat-label">SSID Confusion</div><div class="stat-value" id="d-sc">0</div></div>
              <div class="stat" data-cfg="sae"><div class="stat-label">SAE DoS</div><div class="stat-value" id="d-sae">0</div></div>
              <div class="stat" data-cfg="owe"><div class="stat-label">OWE Abuse</div><div class="stat-value" id="d-owe">0</div></div>
              <div class="stat" data-cfg="frag"><div class="stat-label">FragAttacks</div><div class="stat-value" id="d-frag">0</div></div>
              <div class="stat" data-cfg="pmkid,probe_flood,hshk"><div class="stat-label">Recon</div><div class="stat-value" id="d-rec">0</div></div>
              <div class="stat" data-cfg="attacker_trilat"><div class="stat-label">Hunts</div><div class="stat-value" id="d-ah-n">0</div></div>
              <div class="stat" data-cfg="hshk"><div class="stat-label">KRACK</div><div class="stat-value" id="d-hs-krack">0</div></div>
              <div class="stat" data-cfg="karma"><div class="stat-label">Karma</div><div class="stat-value" id="d-karma">0</div></div>
              <div class="stat" data-cfg="always" title="A flood of open-system authentication requests from many spoofed MACs, as sent by the mdk4 tool"><div class="stat-label">Auth-DoS</div><div class="stat-value" id="d-authflood">0</div></div>
              <div class="stat" data-cfg="eviltwin"><div class="stat-label">Beacon Flood</div><div class="stat-value" id="d-beaconflood">0</div></div>
              <div class="stat" data-cfg="assoc_sleep"><div class="stat-label">Association Sleep</div><div class="stat-value" id="d-asl">0</div></div>
              <div class="stat" data-cfg="probe_flood"><div class="stat-label">Probe Flood</div><div class="stat-value" id="d-pfl">0</div></div>
              <div class="stat" data-cfg="tsf"><div class="stat-label">Two-Channel Twin</div><div class="stat-value" id="d-tsf">0</div></div>
              <div class="stat" data-cfg="jam"><div class="stat-label">Wi-Fi Interference</div><div class="stat-value" id="d-jam">0</div></div>
              <div class="stat" data-cfg="mesh_guard"><div class="stat-label">Mesh Disruption</div><div class="stat-value" id="d-mgd">0</div></div>
              <div class="stat" data-cfg="meshradio"><div class="stat-label">LoRa Radios</div><div class="stat-value" id="d-mrd">0</div></div>
              <div class="stat" data-cfg="rid_spoof"><div class="stat-label">RID Spoof</div><div class="stat-value" id="d-rid-ov">0</div></div>
            </div>
            <div style="font-size:11px;color:var(--mut);margin-bottom:8px;">
              <span class="lbl">Heap:</span><span id="d-heap" class="num">--</span>
              <span class="lbl" style="margin-left:10px;">Drops:</span><span id="d-drops" class="num">--</span>
              <span class="lbl" style="margin-left:10px;">Mesh-gated:</span><span id="d-mgated" class="num">--</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
              <button class="btn danger" onclick="detectClearAll()">Clear All State</button>
              <button class="btn" onclick="detectClearSession()">Clear Session</button>
              <span id="d-sessnote" data-info style="font-size:11px;color:var(--mut);">Clear All State also deletes SD logs.</span>
            </div>
          </div>
        </div>

        <div class="card" data-key="latest">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;">
            <h3 style="margin:0;">Latest Incidents</h3>
            <button class="btn alt" style="padding:6px 12px;font-size:12px;" onclick="detSetTab('incidents')">See all</button>
          </div>
          <div class="sa-wrap" style="margin-top:10px;">
            <table class="sa-tbl"><thead><tr><th style="width:90px;">When</th><th style="width:170px;">Type</th><th>Source</th><th style="width:72px;">Node</th></tr></thead>
              <tbody id="incLatest"><tr><td colspan="4" style="padding:12px;color:var(--mut);">No incidents</td></tr></tbody>
            </table>
          </div>
        </div>

        <div class="card" data-key="apclients">
          <div class="card-header" onclick="toggleCollapse('apClientsCard')">
            <h3><span class="sev sev-clients">clients</span>AP Clients</h3>
            <span class="collapse-icon open" id="apClientsCardIcon">▶</span>
          </div>
          <div class="card-body" id="apClientsCardBody">
            <div id="apClientsArea" style="overflow-x:auto;"><div style="color:var(--mut);font-size:12px;">No clients yet.</div></div>
          </div>
        </div>

        <div class="card" data-key="meshcmd">
          <div class="card-header" onclick="toggleCollapse('meshCmdCard')">
            <h3><span class="sev sev-audit">audit</span>Mesh Commands</h3>
            <span class="collapse-icon open" id="meshCmdCardIcon">&#9654;</span>
          </div>
          <div class="card-body" id="meshCmdCardBody">
            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;">
              <button class="btn alt" onclick="meshCmdClear()" style="padding:6px 12px;font-size:12px;">Clear All Events</button>
            </div>
            <div id="meshCmdArea" style="overflow-x:auto;"><div style="color:var(--mut);font-size:12px;">No commands logged.</div></div>
          </div>
        </div>

        <div class="card" data-key="response">
          <h3>Attack Response</h3>
          <div>
            <div class="ar-box">
              <div class="ar-head">On confirmed attack</div>
              <div class="ar-sub">Needs the attacker's MAC. Runs in order when the radio is free. Once per Hunt Cooldown. Dropped after 15 minutes.</div>
              <div class="ar-row">
                <label class="dsw"><input type="checkbox" id="cfgAttackerTrilat" onchange="arSave()"><span class="dsw-s"></span></label>
                <span class="ar-name">Triangulate attacker</span>
                <input type="number" id="arSecTrilat" aria-label="Response: triangulation (s)" min="10" max="3600" value="60" onchange="arSave()">
                <span class="ar-unit">s</span>
              </div>
              <div class="ar-row">
                <label class="dsw"><input type="checkbox" id="arPcap" onchange="arSave()"><span class="dsw-s"></span></label>
                <span class="ar-name">Packet capture to SD</span>
                <input type="number" id="arSecPcap" aria-label="Response: PCAP (s)" min="10" max="3600" value="120" onchange="arSave()">
                <span class="ar-unit">s</span>
              </div>
              <div class="ar-row">
                <label class="dsw"><input type="checkbox" id="arDevice" onchange="arSave()"><span class="dsw-s"></span></label>
                <span class="ar-name">Device discovery</span>
                <input type="number" id="arSecDevice" aria-label="Response: device scan (s)" min="10" max="3600" value="60" onchange="arSave()">
                <span class="ar-unit">s</span>
              </div>
              <div class="ar-row">
                <label class="dsw"><input type="checkbox" id="arProbe" onchange="arSave()"><span class="dsw-s"></span></label>
                <span class="ar-name">Probe requests</span>
                <input type="number" id="arSecProbe" aria-label="Response: probe (s)" min="10" max="3600" value="60" onchange="arSave()">
                <span class="ar-unit">s</span>
              </div>
              <div class="ar-row">
                <label class="dsw"><input type="checkbox" id="arDrone" onchange="arSave()"><span class="dsw-s"></span></label>
                <span class="ar-name">Drone RID</span>
                <input type="number" id="arSecDrone" aria-label="Response: drone (s)" min="10" max="3600" value="60" onchange="arSave()">
                <span class="ar-unit">s</span>
              </div>
              <div class="ar-row">
                <label class="dsw"><input type="checkbox" id="arPreempt" onchange="arSave()"><span class="dsw-s"></span></label>
                <span class="ar-name">Interrupt scheduled scans</span>
              </div>
              <div class="ar-row">
                <span class="ar-name">Pending response: <span id="arPending" class="num">--</span></span>
                <button class="btn alt" onclick="arCancel()">Cancel pending</button>
              </div>
              <div class="ar-row ar-limits">
                <span class="ar-name">Auto-capture budget</span>
                <input type="number" id="arPcapBudget" aria-label="Response PCAP budget (KB)" min="16" max="262144" step="16" value="512" onchange="arSaveLimits()">
                <span class="ar-unit">MB</span>
                <span class="ar-name">Keep free</span>
                <input type="number" id="arPcapFloor" aria-label="Response PCAP floor (KB)" min="0" max="262144" step="16" value="256" onchange="arSaveLimits()">
                <span class="ar-unit">MB</span>
                <span class="ar-name">Max capture file</span>
                <input type="number" id="arPcapMaxFile" aria-label="Response PCAP max file (MB)" min="8" max="300" step="1" value="100" onchange="arSaveLimits()">
                <span class="ar-unit">MB</span>
                <span class="ar-free" id="arSdFree">--</span>
              </div>
            </div>
          </div>
        </div>

        <div class="card" data-key="detgroups">
          <h3 id="detGrpLab">Detectors</h3>
          <div>
            <div id="dctl-quick" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:6px;margin-bottom:10px;"></div>
            <p data-info data-info-at="detGrpLab">DoS, Rogue AP, Recon, Physical, Mesh and Mesh Radios each turn a whole group on or off.</p>
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(90px,1fr));gap:6px;margin-bottom:8px;">
              <button id="grpchip-dos" class="btn alt" onclick="detGroupToggle('dos')">DoS</button>
              <button id="grpchip-rogue_ap" class="btn alt" onclick="detGroupToggle('rogue_ap')">Rogue AP</button>
              <button id="grpchip-recon" class="btn alt" onclick="detGroupToggle('recon')">Recon</button>
              <button id="grpchip-physical" class="btn alt" onclick="detGroupToggle('physical')">Physical</button>
              <button id="grpchip-mesh" class="btn alt" onclick="detGroupToggle('mesh')">Mesh</button>
              <button id="grpchip-devices" class="btn alt" onclick="detGroupToggle('devices')">Mesh Radios</button>            </div>
            <div class="det-quick">
              <button class="btn alt" onclick="detPreset('all-on')">All On</button>
              <button class="btn alt" onclick="detPreset('all-off')">All Off</button>
              <button class="btn alt" onclick="detPreset('quiet')">Quiet</button>
            </div>
          </div>
        </div>

        <div class="card" data-key="meshradios">
          <div class="card-header" onclick="toggleCollapse('meshRadiosCard')">
            <h3><span class="sev sev-audit">audit</span>Other Mesh Radios</h3>
            <span class="collapse-icon open" id="meshRadiosCardIcon">&#9654;</span>
          </div>
          <div class="card-body" id="meshRadiosCardBody">
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
              <span style="font-size:12px;color:var(--mut);">Heard:</span>
              <span class="num" id="detRadioCount">0</span>
              <button class="btn alt" onclick="fleetPing()" style="padding:6px 12px;font-size:12px;">Ping Nodes</button>
              <button class="btn alt" onclick="fleetClear()" style="padding:6px 12px;font-size:12px;">Clear Roster</button>
            </div>
            <div id="detRadios" class="res-list"></div>
            <div data-info style="font-size:11px;color:var(--mut);margin-top:8px;">Text only. No signal strength or hop count.</div>
          </div>
        </div>

        <div style="margin:4px 0 10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;" data-dtab-target="detectors">
          <input id="det-filter" aria-label="Filter detections" placeholder="Filter (e.g. deauth, karma, frag)" oninput="detApplyFilters()" style="max-width:240px;">
          <a class="btn alt" href="/detect" target="_blank" rel="noopener">Raw detector logs</a>
          <div class="det-chips" id="det-chips">
            <span class="det-chip all" data-sev="all">All</span>
            <span class="det-chip crit" data-sev="crit">Crit</span>
            <span class="det-chip high" data-sev="high">High</span>
            <span class="det-chip med" data-sev="med">Med</span>
            <span class="det-chip info" data-sev="info">Info</span>
            <span class="det-chip" data-sev="firing" style="background:rgba(34,197,94,.14);color:#16a34a;border:1px solid rgba(34,197,94,.45);">Firing</span>
          </div>
        </div>

        <div class="card" data-key="dos">
          <div class="card-header" onclick="toggleCollapse('detDosCard')">
            <h3><span class="sev high">dos</span>DoS Defense</h3>
            <span class="collapse-icon open" id="detDosCardIcon">▶</span>
          </div>
          <div class="card-body" id="detDosCardBody">
            <div id="dos-rows" style="font-size:12px;"></div>
          </div>
        </div>

        <div class="card" data-key="rogue">
          <div class="card-header" onclick="toggleCollapse('detRogueCard')">
            <h3><span class="sev high">rogue</span>Rogue AP</h3>
            <span class="collapse-icon open" id="detRogueCardIcon">▶</span>
          </div>
          <div class="card-body" id="detRogueCardBody">
            <div id="rogue-rows"></div>
          </div>
        </div>

        <div class="card" data-key="recongrp">
          <div class="card-header" onclick="toggleCollapse('detReconGrpCard')">
            <h3><span class="sev high">recon</span>Recon / Harvest</h3>
            <span class="collapse-icon open" id="detReconGrpCardIcon">▶</span>
          </div>
          <div class="card-body" id="detReconGrpCardBody">
            <div id="recon-rows"></div>
            <div style="font-size:11px;color:var(--mut);margin:8px 0 6px;">Pwnagotchi sightings</div>
            <button class="btn alt" onclick="pwnaClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="pwna-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="physical">
          <div class="card-header" onclick="toggleCollapse('detPhysCard')">
            <h3><span class="sev info">phys</span>Physical Layer</h3>
            <span class="collapse-icon open" id="detPhysCardIcon">▶</span>
          </div>
          <div class="card-body" id="detPhysCardBody">
            <div id="physical-rows"></div>
          </div>
        </div>

        <div class="card" data-key="mesh">
          <div class="card-header" onclick="toggleCollapse('detMeshGrpCard')">
            <h3><span class="sev info">mesh</span>Mesh Disruption</h3>
            <span class="collapse-icon open" id="detMeshGrpCardIcon">▶</span>
          </div>
          <div class="card-body" id="detMeshGrpCardBody">
            <div id="mesh-rows"></div>
          </div>
        </div>

        <div class="card" data-key="devices" data-sev="info">
          <div class="card-header" onclick="toggleCollapse('detDevCard')">
            <h3><span class="sev info">device</span>Mesh Radios Nearby <span class="num" id="dev-n">0</span></h3>
            <span class="collapse-icon open" id="detDevCardIcon">▶</span>
          </div>
          <div class="card-body" id="detDevCardBody">
            <div id="devices-rows"></div>
            <div data-info style="font-size:11px;color:var(--mut);margin:8px 0 6px;">Radio detection adds a Bluetooth scan.</div>
            <button class="btn alt" onclick="devClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="dev-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div id="ble-rows" style="display:none;"></div>

        <div class="card" data-key="meshcfg">
          <h3>Mesh &amp; Thresholds</h3>
          <div class="ar-box">
            <div class="mc-head">
              <div><div class="ar-head">Send alerts over mesh</div><div class="ar-sub" style="margin:0;">Turn detectors on in the Detectors tab.</div></div>
              <div class="det-quick">
                <button class="btn alt" onclick="detPreset('mesh-all')">All on</button>
                <button class="btn alt" onclick="detPreset('mesh-silent')">All off</button>
              </div>
            </div>
            <div id="cfg-mesh" class="mc-grid" style="margin-top:8px;"></div>
          </div>
          <div class="ar-box">
            <div class="ar-head" style="margin-bottom:10px;">Thresholds</div>
            <div id="cfg-thresh" class="mc-thr"></div>
            <div class="mc-foot"><button class="btn primary" onclick="detSaveThresh()">Save thresholds</button></div>
          </div>
        </div>

        <div class="card" data-key="meshdef">
          <h3>Mesh Defense</h3>
          <div>
            <div class="dn-tiles">
              <div class="dn-tile sm"><small>PPS lock</small><div id="d-pps">--</div></div>
              <div class="dn-tile sm"><small>Shared baseline, local</small><div id="d-bl">--</div></div>
              <div class="dn-tile sm"><small>Shared baseline, neighbors</small><div id="d-bn">--</div></div>
              <div class="dn-tile sm"><small>Quorum candidates</small><div id="d-qc">0</div></div>
              <div class="dn-tile sm"><small>Verbose log</small><div style="min-height:44px;display:flex;align-items:center;"><label class="dsw"><input type="checkbox" id="d-verbose" aria-label="Verbose log" onchange="detVerbose(this.checked)"><span class="dsw-s"></span></label></div></div>
            </div>
            <details style="margin-top:12px;">
              <summary><span>▶</span> Quorum Status</summary>
              <div style="display:flex;gap:6px;flex-wrap:wrap;margin:6px 0;">
                <input id="q-type-in" aria-label="Hunt type" type="text" placeholder="type (e.g. PMKID)" maxlength="16" style="width:140px;">
                <input id="q-n-in" aria-label="Hunt nodes" type="number" min="1" max="10" placeholder="nodes" style="width:70px;">
                <button class="btn" onclick="quorumSet()">Set</button>
              </div>
              <pre id="d-quorum" class="log-pre">--</pre>
            </details>
          </div>
        </div>

        <div id="det-grid">
        <div class="card" data-key="rid" data-sev="high">
          <div class="card-header" onclick="toggleCollapse('detRidCard')">
            <h3><span class="sev high">high</span>Remote ID Spoof Validator</h3>
            <span class="collapse-icon" id="detRidCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detRidCardBody"><pre id="d-rid" class="log-pre">--</pre></div>
        </div>

        <div class="card" data-key="recon" data-sev="high" data-alert="A nearby device keeps probing for Wi-Fi networks.">
          <div class="card-header" onclick="toggleCollapse('detReconCard')">
            <h3><span class="sev high">high</span>Hostile Recon Scoring</h3>
            <span class="collapse-icon" id="detReconCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detReconCardBody">
            <button class="btn alt" onclick="detectClearRecon()" style="margin-bottom:6px;">Clear</button>
            <pre id="d-recpre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="karma" data-sev="crit" data-alert="A fake access point answered this node's bait probe.">
          <div class="card-header" onclick="toggleCollapse('detKarmaCard')">
            <h3><span class="sev crit">crit</span>KARMA Probe-Bait</h3>
            <span class="collapse-icon" id="detKarmaCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detKarmaCardBody">
            <div style="font-size:12px;line-height:1.7;">
              <span class="lbl">Bait:</span><span id="km-on" class="num">--</span>
              <span class="lbl" style="margin-left:10px;">Candidates:</span><span id="km-c" class="num">0</span>
              <span class="lbl" style="margin-left:10px;">Confirmed:</span><span id="km-x" class="num">0</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;margin:6px 0;">
              <button class="btn" onclick="kmToggle(1)">Bait On</button>
              <button class="btn alt" onclick="kmToggle(0)">Bait Off</button>
              <button class="btn alt" onclick="kmClear()">Clear</button>
            </div>
            <pre id="km-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="hunts" data-sev="crit" data-alert="This node is locating a device that sent attack frames.">
          <div class="card-header" onclick="toggleCollapse('detHuntCard')">
            <h3><span class="sev crit">crit</span>Attacker Reverse-Trilat <span class="num" id="ah-n">0</span></h3>
            <span class="collapse-icon" id="detHuntCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detHuntCardBody">
            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px;">
              <input id="ah-cooldown-in" aria-label="Hunt cooldown (s)" type="number" min="1" max="3600" placeholder="cooldown s" style="width:110px;">
              <button class="btn" onclick="ahCooldown()">Set Cooldown</button>
              <button class="btn alt" onclick="ahClear()">Clear</button>
            </div>
            <pre id="ah-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="handshake" data-sev="crit" data-alert="Another node reported a replayed Wi-Fi handshake message.">
          <div class="card-header" onclick="toggleCollapse('detHshkCard')">
            <h3><span class="sev crit">crit</span>Handshakes + KRACK <span class="num" id="hs-n">0</span></h3>
            <span class="collapse-icon" id="detHshkCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detHshkCardBody">
            <button class="btn alt" onclick="hsClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="hs-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="probegraph" data-sev="info">
          <div class="card-header" onclick="toggleCollapse('detPgCard')">
            <h3><span class="sev info">info</span>Probe-Graph (mesh) <span class="num" id="pg-n">0</span></h3>
            <span class="collapse-icon" id="detPgCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detPgCardBody">
            <button class="btn alt" onclick="pgClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="pg-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="tsf" data-sev="info">
          <div class="card-header" onclick="toggleCollapse('detTsfCard')">
            <h3><span class="sev info">info</span>Two-Channel Twin <span class="num" id="tsf-n">0</span></h3>
            <span class="collapse-icon" id="detTsfCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detTsfCardBody">
            <button class="btn alt" onclick="tsfClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="tsf-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="bcnforge" data-sev="high" data-alert="A forged access point beacon was seen.">
          <div class="card-header" onclick="toggleCollapse('detBcnForgeCard')">
            <h3><span class="sev high">high</span>Beacon Forgery <span class="num" id="bf-n">0</span></h3>
            <span class="collapse-icon" id="detBcnForgeCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detBcnForgeCardBody">
            <button class="btn alt" onclick="bfClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="bf-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="pmkidforge" data-sev="crit" data-alert="A forged Wi-Fi handshake message was seen.">
          <div class="card-header" onclick="toggleCollapse('detPmkidForgeCard')">
            <h3><span class="sev crit">crit</span>PMKID Forgery <span class="num" id="pf-n">0</span></h3>
            <span class="collapse-icon" id="detPmkidForgeCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detPmkidForgeCardBody">
            <button class="btn alt" onclick="pfClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="pf-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="eapolbait" data-sev="crit" data-alert="A device was knocked off Wi-Fi and its handshake followed.">
          <div class="card-header" onclick="toggleCollapse('detEapolBaitCard')">
            <h3><span class="sev crit">crit</span>EAPOL Capture-Bait <span class="num" id="eb-n">0</span></h3>
            <span class="collapse-icon" id="detEapolBaitCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detEapolBaitCardBody">
            <button class="btn alt" onclick="ebClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="eb-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="probeflood" data-sev="high" data-alert="A burst of Wi-Fi probe requests was seen.">
          <div class="card-header" onclick="toggleCollapse('detProbeFloodCard')">
            <h3><span class="sev high">high</span>Probe Flood <span class="num" id="pfl-n">0</span></h3>
            <span class="collapse-icon" id="detProbeFloodCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detProbeFloodCardBody">
            <button class="btn alt" onclick="pflClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="pfl-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="assocsleep" data-sev="high" data-alert="A burst of forged join requests hit one access point.">
          <div class="card-header" onclick="toggleCollapse('detAssocSleepCard')">
            <h3><span class="sev high">high</span>Assoc-Sleep <span class="num" id="as-n">0</span></h3>
            <span class="collapse-icon" id="detAssocSleepCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detAssocSleepCardBody">
            <button class="btn alt" onclick="asClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="as-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="jamming" data-sev="high" data-alert="A Wi-Fi channel's noise level jumped.">
          <div class="card-header" onclick="toggleCollapse('detJamCard')">
            <h3><span class="sev high">high</span>WiFi Interference <span class="num" id="jam-n">0</span></h3>
            <span class="collapse-icon" id="detJamCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detJamCardBody">
            <button class="btn alt" onclick="jamClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="jam-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="meshguard" data-sev="high" data-alert="Something is disrupting this node's mesh channel.">
          <div class="card-header" onclick="toggleCollapse('detMeshGuardCard')">
            <h3><span class="sev high">high</span>Mesh Disruption <span class="num" id="mgd-n">0</span></h3>
            <span class="collapse-icon" id="detMeshGuardCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detMeshGuardCardBody">
            <button class="btn alt" onclick="mgdClear()" style="margin-bottom:6px;">Clear</button>
            <pre id="mgd-pre" class="log-pre">--</pre>
          </div>
        </div>

        <div class="card" data-key="tof" data-sev="info">
          <div class="card-header" onclick="toggleCollapse('detTofCard')">
            <h3><span class="sev info">info</span>Mesh Link RTT <span class="num" id="tof-n">0</span></h3>
            <span class="collapse-icon" id="detTofCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detTofCardBody">
            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px;">
              <input id="tof-target-in" aria-label="Triangulation target node" type="text" placeholder="nodeId or *" style="width:140px;">
              <button class="btn" onclick="tofPing()">Ping</button>
              <button class="btn alt" onclick="tofClear()">Clear</button>
            </div>
            <pre id="tof-pre" class="log-pre">--</pre>
          </div>
        </div>


        <div class="card" data-key="analysis">
          <h3>Sentinel Analysis</h3>
          <div class="data-header">
            <select id="saType" onchange="loadSentinelAnalysis()" aria-label="Sentinel analysis type"><option value="ALL">All Types</option></select>
            <input type="text" id="saSearch" aria-label="Sentinel analysis search" placeholder="Search..." oninput="loadSentinelAnalysis()">
            <div class="tb-acts">
              <button class="btn alt" onclick="refreshSentinelAnalysis()">Refresh</button>
              <a class="btn alt" href="/api/incidents.jsonl" download>Export</a>
              <button class="btn danger" onclick="clearSentinelAnalysis()">Clear</button>
              <button class="btn alt privacy-toggle" type="button" onclick="togglePrivacy()"></button>
            </div>
          </div>
          <div id="saArea" style="overflow-x:auto;"><div class="data-empty">Open to load Sentinel incidents.</div></div>
        </div>

        <div class="card" data-key="events" data-sev="high">
          <div class="card-header" onclick="toggleCollapse('detEventsCard')">
            <h3><span class="sev high">high</span>Incidents (Session)</h3>
            <span class="collapse-icon" id="detEventsCardIcon">▶</span>
          </div>
          <div class="card-body collapsed" id="detEventsCardBody">
            <div style="display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap;align-items:center;">
              <label style="font-size:12px;color:var(--mut);margin:0;">Filter:</label>
              <select id="incFilter" aria-label="Incident filter" style="width:auto;padding:6px 10px;font-size:12px;">
                <option value="">ALL</option>
                <option>DEAUTH_FORGE</option>
                <option>DEAUTH_FLOOD</option>
                <option>EVILTWIN</option>
                <option>KARMA_CAND</option>
                <option>KARMA_CONFIRMED</option>
                <option>BEACON_FORGE</option>
                <option>PMKID_HARVEST</option>
                <option>PMKID_FORGE</option>
                <option>EAPOL_BAIT</option>
                <option>PROBE_FLOOD</option>
                <option>ASSOC_SLEEP</option>
                <option>SAE_DOS</option>
                <option>OWE_ABUSE</option>
                <option>FRAG</option>
                <option>KRACK</option>
                <option>PWNAGOTCHI</option>
                <option>RADIO_DETECTED</option>
                <option>ATTACKER_HUNT</option>
                <option>RECON</option>
                <option>JAMMING</option>
                <option>JAMMING_BASELINE</option>
              </select>
              <label style="font-size:12px;color:var(--mut);margin:0;">Source:</label>
              <select id="incSrc" aria-label="Incident source" style="width:auto;padding:6px 10px;font-size:12px;">
                <option value="">ALL</option>
                <option value="local">Local Only</option>
                <option value="peer">Peers Only</option>
              </select>
              <span id="incCount" style="font-size:12px;color:var(--mut);">--</span>
              <div class="tb-acts">
                <button class="btn alt" onclick="loadIncidents()">Refresh</button>
                <button class="btn alt" onclick="downloadIncidents()">Download .jsonl</button>
                <button class="btn danger" onclick="clearIncidents()">Clear All</button>
                <button class="btn alt privacy-toggle" type="button" onclick="togglePrivacy()"></button>
              </div>
            </div>
            <div class="sa-wrap" style="max-height:380px;">
              <table class="sa-tbl" id="incTable">
                <thead>
                  <tr>
                    <th style="width:90px;">Time</th>
                    <th style="width:72px;">Node</th>
                    <th style="width:170px;">Src</th>
                    <th style="width:170px;">Type</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody id="incBody"><tr><td colspan="5" style="padding:12px;color:var(--mut);">Loading…</td></tr></tbody>
              </table>
            </div>
          </div>
        </div>
        </div><!-- /det-grid -->
        </div>
        </div>
      </div>
      <!-- ===== /DETECT TAB ===== -->

      <div align="center" class="footer">v1.0.5.2 Beta)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML( C5)HTML"
#endif
R"HTML( | Node: <span id="footerNodeId">--</span></div>
    </div>

      <script>
      let tickRunning = false;
      let selectedMode = '0';
      let baselineUpdateInterval = null;
      let lastScanningState = false;
      let stopResultsRefresh = 0;
      let lastResultsText = '';
      let meshEnabled = true;
      let vibrationEnabled = true;
      let hbEnabled = false;
      let meshcoreOn = false;
      let privacyMode = localStorage.getItem('privacyMode') === '1';
      let lastScanStartTime = 0;
      let radioBusy = false;
      let radioBusyTask = '';
      let prevUniqueDevices = 0;
      let stopPending = false;
      let scanFinishing = false;
      let stopStalled = false;
      let stopWatchGen = 0;
      let stopWatchActive = false;
      let resultsPolling = false;
      let resultsEpoch = 0;
      let diagFailStreak = 0;
      let nodeReachable = true;
      let resultsSynced = false;
      let loadEverSucceeded = false;
      const scanDebounce = {
        listScan: { inProgress: false, lastSubmit: 0, cooldown: 1000 },
        sniffer: { inProgress: false, lastSubmit: 0, cooldown: 1000 }
      };


      function isRadioBusy() {
        if (stopPending) {
          toast('Stopping. Waiting for the radio.', 'warning');
          return true;
        }
        if (radioBusy) {
          toast('Radio busy: ' + (scanTaskLabels[radioBusyTask] || radioBusyTask || 'scan') + ' is running. Stop it first.', 'warning');
          return true;
        }
        return false;
      }

      function setScanControlsStopping() {
        for (const k in scanDebounce) { scanDebounce[k].inProgress = true; }
        [document.getElementById('startDetectionBtn'), document.querySelector('#s button')].forEach(function(btn) {
          if (!btn) return;
          btn.textContent = 'Stopping…';
          btn.classList.remove('primary');
          btn.classList.add('danger');
          btn.type = 'button';
          btn.onclick = null;
          btn.disabled = true;
        });
      }

      function resetScanControls() {
        stopStalled = false;
        for (const k in scanDebounce) { scanDebounce[k].inProgress = false; scanDebounce[k].lastSubmit = 0; }
        const startDetectionBtn = document.getElementById('startDetectionBtn');
        if (startDetectionBtn) {
          const dm = document.getElementById('detectionMode');
          startDetectionBtn.textContent = (dm && dm.value === 'pcap') ? 'Start Capture' : 'Start Scan';
          startDetectionBtn.classList.remove('danger');
          startDetectionBtn.classList.add('primary');
          startDetectionBtn.type = 'submit';
          startDetectionBtn.onclick = null;
          startDetectionBtn.disabled = false;
        }
        const startScanBtn = document.querySelector('#s button');
        if (startScanBtn) {
          startScanBtn.textContent = 'Start Scan';
          startScanBtn.classList.remove('danger');
          startScanBtn.classList.add('primary');
          startScanBtn.type = 'submit';
          startScanBtn.onclick = null;
          startScanBtn.disabled = false;
        }
      }

      // matches firmware parseMac6() + T-<digits> identity
      function isTriangulateTarget(v) {
        const t = String(v || '').trim();
        return /^T-\d{4,7}$/.test(t) || t.replace(/[^0-9a-fA-F]/g, '').length === 12;
      }

      // first Target List entry usable as a triangulation target; skips OUIs and SSIDs
      function firstTriangulatableTarget() {
        const el = document.getElementById('list');
        if (!el) return '';
        for (const line of String(el.value || '').split('\n')) {
          const t = line.trim();
          if (!t || t.startsWith('#')) continue;
          if (/^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/.test(t) || /^[0-9a-fA-F]{12}$/.test(t) || /^T-\d{4,7}$/.test(t)) return t;
        }
        return '';
      }

      function syncStopAllBtn() {
        const b = document.getElementById('stopAllBtn');
        if (!b) return;
        const show = radioBusy || stopPending;
        b.style.display = show ? 'inline-block' : 'none';
        b.classList.toggle('disabled', stopPending && !stopStalled);
        b.textContent = (stopPending && !stopStalled) ? 'STOPPING' : 'STOP';
      }

      function stopScan(e) {
        if (e) e.preventDefault();
        if (stopPending && !stopStalled) return false;
        stopPending = true;
        stopStalled = false;
        lastScanStartTime = 0;
        document.querySelectorAll('#r .res-scanning').forEach(function(p) { p.remove(); });
        setScanControlsStopping();
        if (baselineUpdateInterval) { clearInterval(baselineUpdateInterval); baselineUpdateInterval = null; prevUniqueDevices = 0; }
        setScanStatus('Stopping', 'active');
        syncStopAllBtn();
        fetch('/stop').then(r => r.text()).then(t => toast(t || 'Scan stopped'))
          .catch(err => toast('Stop failed: ' + err, 'error'));
        awaitStopConfirmed();
        return false;
      }

      async function awaitStopConfirmed() {
        const gen = ++stopWatchGen;
        const stallAt = Date.now() + 15000;
        let warned = false;
        stopWatchActive = true;
        try {
        while (stopPending && gen === stopWatchGen) {
          await new Promise(r => setTimeout(r, 400));
          if (gen !== stopWatchGen) return;
          let d = '';
          try { d = await (await fetch('/diag')).text(); } catch (err) { continue; }
          if (gen !== stopWatchGen) return;
          if (!d.includes('Scanning: yes')) {
            stopPending = false;
            radioBusy = false;
            radioBusyTask = '';
            setScanStatus('Idle', 'idle');
            resetScanControls();
            syncStopAllBtn();
            resultsPoll(true);
            tick();
            return;
          }
          if (!warned && Date.now() > stallAt) {
            warned = true;
            stopStalled = true;
            syncStopAllBtn();
            toast('Radio still busy after 15 s. Press STOP again.', 'warning');
          }
        }
        } finally {
          if (gen === stopWatchGen) stopWatchActive = false;
        }
      }

      function resIsEditing(el) {
        const ae = document.activeElement;
        if (!ae || !el.contains(ae)) return false;
        return ae.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName || '');
      }

      function resHasSelection(el) {
        const sel = window.getSelection && window.getSelection();
        if (!sel || sel.isCollapsed || !sel.rangeCount) return false;
        if (!sel.toString().trim()) return false;
        const r = sel.getRangeAt(0);
        return el.contains(r.commonAncestorContainer) || el.contains(r.startContainer) || el.contains(r.endContainer);
      }

      function resCopyFallback(text) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;opacity:0';
        document.body.appendChild(ta);
        let ok = false;
        try {
          if (/ipad|iphone|ipod/i.test(navigator.userAgent)) {
            const r = document.createRange();
            r.selectNodeContents(ta);
            const s = window.getSelection();
            s.removeAllRanges();
            s.addRange(r);
            ta.setSelectionRange(0, text.length);
          } else {
            ta.select();
          }
          ok = document.execCommand('copy');
        } catch (e) {
          ok = false;
        }
        ta.remove();
        const s = window.getSelection();
        if (s) s.removeAllRanges();
        return ok;
      }

      function resCopy(text) {
        if (navigator.clipboard && window.isSecureContext) {
          return navigator.clipboard.writeText(text).then(() => true, () => resCopyFallback(text));
        }
        return Promise.resolve(resCopyFallback(text));
      }

      function resSelectNode(el) {
        const sel = window.getSelection();
        if (!sel) return;
        const r = document.createRange();
        r.selectNodeContents(el);
        sel.removeAllRanges();
        sel.addRange(r);
      }

      function resIdentOf(el) {
        const clone = el.cloneNode(true);
        clone.querySelectorAll('svg,sup,.res-badge,.res-row-meta').forEach(n => n.remove());
        const txt = clone.textContent.replace(/\s+/g, ' ').trim();
        const mac = txt.match(/(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}/);
        return mac ? mac[0].toUpperCase() : txt;
      }

      (function bindResultsCopy() {
        const box = document.getElementById('r');
        if (!box) return;
        box.addEventListener('click', e => {
          const el = e.target.closest('.res-mac,.res-ident:not(.name),.res-row>span:first-child');
          if (!el || !box.contains(el)) return;
          if (resHasSelection(box)) return;
          const val = resIdentOf(el);
          if (!val || val.length > 128) return;
          e.preventDefault();
          e.stopPropagation();
          resCopy(val).then(ok => {
            if (ok) {
              el.classList.add('res-copied');
              setTimeout(() => el.classList.remove('res-copied'), 900);
              toast(val + ' copied', 'success');
            } else {
              resSelectNode(el);
              toast('Clipboard blocked. Text is selected, press Ctrl/⌘+C.', 'warning');
            }
          });
        });
      })();

      function morphKids(a, b) {
        const next = Array.from(b.childNodes);
        next.forEach((n, i) => {
          const o = a.childNodes[i];
          if (!o) { a.appendChild(n); return; }
          if (o.nodeType !== n.nodeType || o.nodeName !== n.nodeName ||
              (o.nodeType === 1 && (o.id !== n.id || o.type !== n.type))) { a.replaceChild(n, o); return; }
          if (o.nodeType !== 1) { if (o.nodeValue !== n.nodeValue) o.nodeValue = n.nodeValue; return; }
          const keep = k => k === 'open' && o.nodeName === 'DETAILS';
          Array.from(o.attributes).forEach(at => { if (!keep(at.name) && !n.hasAttribute(at.name)) o.removeAttribute(at.name); });
          Array.from(n.attributes).forEach(at => { if (!keep(at.name) && o.getAttribute(at.name) !== at.value) o.setAttribute(at.name, at.value); });
          const sel = o.nodeName === 'SELECT' ? n.selectedIndex : -1;
          morphKids(o, n);
          if (o !== document.activeElement) {
            if (o.nodeName === 'INPUT') { o.checked = n.checked; if (o.value !== n.value) o.value = n.value; }
            else if (o.nodeName === 'SELECT') o.selectedIndex = sel;
            else if (o.nodeName === 'TEXTAREA' && o.value !== n.value) o.value = n.value;
          }
        });
        while (a.childNodes.length > next.length) a.removeChild(a.lastChild);
      }
      function setHtml(el, html) {
        const t = document.createElement('template');
        t.innerHTML = html;
        morphKids(el, t.content);
      }
      document.addEventListener('toggle', e => {
        const d = e.target;
        if (!(d instanceof HTMLDetailsElement) || !d.open || !d._userToggle) return;
        d._userToggle = false;
        requestAnimationFrame(() => {
          let p = d.parentElement;
          while (p && p !== document.body && !/(auto|scroll)/.test(getComputedStyle(p).overflowY)) p = p.parentElement;
          const inBox = !!p && p !== document.body;
          const hdr = document.querySelector('.header');
          const b = inBox ? p.getBoundingClientRect() : { top: 0, bottom: innerHeight };
          const top = Math.max(b.top, hdr ? hdr.getBoundingClientRect().bottom : 0) + 8;
          const bottom = Math.min(b.bottom, innerHeight) - 8;
          const r = d.getBoundingClientRect();
          let dy = 0;
          if (r.bottom > bottom) dy = Math.min(r.bottom - bottom, r.top - top);
          else if (r.top < top) dy = r.top - top;
          if (dy) (inBox ? p : window).scrollBy({ top: dy, behavior: 'smooth' });
        });
      }, true);
      document.addEventListener('click', e => {
        const s = e.target.closest && e.target.closest('summary');
        if (s && s.parentElement instanceof HTMLDetailsElement) s.parentElement._userToggle = true;
      }, true);

      function renderResults(text) {
        const el = document.getElementById('r');
        if (!el) return;
        const dkey = sm => sm.textContent.trim().replace(/\s*\([^)]*\)\s*$/, '');
        const openCards = new Set();
        el.querySelectorAll('[id$="Content"]').forEach(c => { if (c.style.display !== 'none') openCards.add(c.id); });
        const dkeyOf = d => { if (d.dataset.dkey) return d.dataset.dkey; const sm = d.querySelector('summary'); return sm ? dkey(sm) : ''; };
        const openDetails = new Set();
        el.querySelectorAll('details[open]').forEach(d => { const k = dkeyOf(d); if (k) openDetails.add(k); });
        const closedDetails = new Set();
        el.querySelectorAll('details:not([open])').forEach(d => { const k = dkeyOf(d); if (k) closedDetails.add(k); });

        const nextHtml = parseAndStyleResults(text);
        if (nextHtml === window._resLastHtml) return;
        window._resLastHtml = nextHtml;
        setHtml(el, nextHtml);
        if (typeof pcapPaintList === 'function') pcapPaintList();

        openCards.forEach(id => {
          const c = document.getElementById(id);
          if (!c) return;
          c.style.display = 'block';
          const icon = document.getElementById(id.replace('Content', 'Icon'));
          if (icon) { icon.style.transform = 'rotate(0deg)'; icon.textContent = '▼'; }
        });
        if (openDetails.size || closedDetails.size) el.querySelectorAll('details').forEach(d => { const k = dkeyOf(d); if (k && openDetails.has(k)) d.open = true; else if (k && closedDetails.has(k)) d.open = false; });
        if (typeof sortResultsDisplay === 'function') sortResultsDisplay();
        if (typeof updateSortOptions === 'function') updateSortOptions();
        privacyApply(el);
      }

      async function resultsPoll(force) {
        if (resultsPolling) return;
        if (!force && !radioBusy && stopResultsRefresh <= 0 && resultsSynced) return;
        const el = document.getElementById('r');
        if (el && resIsEditing(el)) return;
        if (el && resHasSelection(el)) return;
        resultsPolling = true;
        const epoch = resultsEpoch;
        try {
          const ctl = new AbortController();
          const to = setTimeout(() => ctl.abort(), 5000);
          let txt;
          try {
            const resp = await fetch('/results', {signal: ctl.signal});
            if (!resp.ok) return;
            txt = await resp.text();
          }
          finally { clearTimeout(to); }
          if (epoch !== resultsEpoch) return;
          resultsSynced = true;
          const placeholder = !txt || txt.trim() === '' || txt.includes('None yet') || txt.includes('No scan data');
          if (radioBusy && placeholder) return;
          const isCsi = txt.includes('CSI Motion Detection');
          if (isCsi) {
            try {
              window._csiJson = await (await fetch('/csi-json')).json();
            } catch (e) {
              console.warn('resultsPoll: /csi-json fetch failed', e);
              window._csiJson = null;
            }
          } else if (window._csiJson) {
            window._csiJson = null;
          }
          if (txt === lastResultsText && !isCsi) return;
          renderResults(txt);
          lastResultsText = txt;
        } catch (e) {
          console.warn('resultsPoll: /results fetch failed', e);
        } finally {
          resultsPolling = false;
          if (!radioBusy && stopResultsRefresh > 0) stopResultsRefresh--;
        }
      }

      function switchPage(pageName) {
        if (document.activeElement) document.activeElement.blur();
        document.querySelectorAll('.page-tab-btn').forEach(function(b) { b.classList.remove('active'); });
        document.querySelectorAll('.page-tab').forEach(function(p) { p.classList.remove('active'); });
        var btn = document.querySelector('.page-tab-btn[onclick*="' + pageName + '"]');
        if (btn) btn.classList.add('active');
        var pg = document.getElementById('page-' + pageName);
        if (pg) pg.classList.add('active');
        window.scrollTo(0, 0);
        if (pageName === 'results' && typeof resultsPoll === 'function') resultsPoll(true);
        if (pageName === 'results' && typeof refreshPcapList === 'function') refreshPcapList();
        if (pageName === 'results' && typeof evLoad === 'function') evLoad(false);
        if (pageName === 'data' && typeof loadDataSet === 'function') loadDataSet();
        if (pageName === 'detect') {
          if (typeof sentinelRefresh === 'function') sentinelRefresh();
          if (typeof detAllTicks === 'function') detAllTicks();
          if (typeof detRenderBanner === 'function') detRenderBanner();
          if (typeof loadIncidents === 'function') loadIncidents();
        }
        if (pageName === 'system') {
          if (typeof updateBatterySaverStatus === 'function') updateBatterySaverStatus();
          if (typeof pollSecureState === 'function') pollSecureState();
        }
        if ((pageName === 'system' || pageName === 'detect') && typeof fleetPoll === 'function') fleetPoll();
      }
      function pageActive(name) {
        if (document.hidden) return false;
        var p = document.getElementById('page-' + name);
        return !!(p && p.classList.contains('active'));
      }

      function fleetEsc(s) {
        return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      }
      function fleetAge(ms) {
        ms = ms || 0;
        if (ms < 60000) return Math.round(ms / 1000) + 's';
        if (ms < 3600000) return Math.round(ms / 60000) + 'm';
        return Math.round(ms / 3600000) + 'h';
      }
      function fleetUptime(sec) {
        sec = sec || 0;
        var h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
        return h ? (h + 'h ' + m + 'm') : (m + 'm');
      }
      function fleetStat(label, value, cls) {
        return '<div class="res-kv' + (cls ? ' ' + cls : '') + '"><div class="res-kv-lab">' + label +
               '</div><div class="res-kv-val sm">' + value + '</div></div>';
      }
      function fleetNodeCard(p) {
        var h = '<div class="res-card ' + (p.alive ? 'ok' : '') + '"><div class="res-card-head">';
        h += '<span class="res-id"><span class="res-mac" data-name="' + fleetEsc(p.id) + '">' + fleetEsc(p.id) + '</span>';
        h += '<span class="res-badge ' + (p.type === 'RADAR' ? 'alert' : 'acc') + '">' + fleetEsc(p.type || 'NODE') + '</span>';
        h += '<span class="res-badge ' + (p.alive ? 'ok' : '') + '">' + (p.alive ? 'Online' : 'Stale') + '</span>';
        if (p.self) h += '<span class="res-badge acc">This node</span>';
        h += '</span>';
        h += '<div class="res-metric"><span class="res-metric-val">' + fleetAge(p.age_ms) + '</span><span class="res-metric-lab">Last heard</span></div>';
        h += '</div>';
        h += '<div class="res-kvs">';
        if (p.mode) h += fleetStat('Mode', fleetEsc(p.mode));
        if (p.uptime) h += fleetStat('Uptime', fleetUptime(p.uptime));
        if (p.temp) h += fleetStat('Temp', p.temp + '&deg;C');
        h += fleetStat(p.type === 'RADAR' ? 'Detections' : 'Hits', p.hits || 0);
        if (p.alms) h += fleetStat('Alarms', p.alms);
        h += '</div>';
        if (p.gps) h += '<div class="res-note"><span class="res-note-lab">Position</span><span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--acc);">' + p.lat.toFixed(5) + ', ' + p.lon.toFixed(5) + '</span></div>';
        if (!p.self && /^[A-Za-z0-9]{2,5}$/.test(p.id)) {
          var nid = fleetEsc(p.id);
          h += '<div class="fl-acts">';
          h += '<button type="button" class="btn" data-fleet-node="' + nid + '" data-fleet-act="STATUS">Status</button>';
          h += '<button type="button" class="btn" data-fleet-node="' + nid + '" data-fleet-act="STOP">Stop</button>';
          h += '<button type="button" class="btn" data-fleet-node="' + nid + '" data-fleet-act="sched">Schedules</button>';
          h += '</div>';
        }
        h += '</div>';
        return h;
      }
      function fleetRadioCard(r) {
        var h = '<div class="res-card ' + (r.alive ? 'alert' : '') + '"><div class="res-card-head">';
        h += '<span class="res-id"><span class="res-mac" data-name="' + fleetEsc(r.id) + '">' + fleetEsc(r.id) + '</span>';
        h += '<span class="res-badge ' + (r.ctrl ? 'acc' : '') + '">' + (r.ctrl ? 'Control' : 'Unknown') + '</span></span>';
        h += '<div class="res-metric"><span class="res-metric-val">' + fleetAge(r.age_ms) + '</span><span class="res-metric-lab">Last heard</span></div>';
        h += '</div>';
        h += '<div class="res-kvs">';
        h += fleetStat('Msgs', r.msgs);
        h += fleetStat('First heard', fleetAge(r.first_ms) + ' ago');
        h += '</div>';
        if (r.last) h += '<div class="res-note"><span class="res-note-lab">Last line</span><span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mut);word-break:break-all;">' + fleetEsc(r.last) + '</span></div>';
        h += '</div>';
        return h;
      }
      function fleetFill(el, rows, render, emptyMsg) {
        if (!el) return;
        setHtml(el, rows.length
          ? rows.map(render).join('')
          : '<div class="fl-empty">' + emptyMsg + '</div>');
        if (rows.length && typeof privacyMode !== 'undefined' && privacyMode
            && typeof applyPrivacyToElement === 'function') applyPrivacyToElement(el);
      }
      function fleetRender(d) {
        var peers = (d && d.peers) || [];
        var radios = (d && d.radios) || [];
        var bySeen = function(a, b) { return (b.alive ? 1 : 0) - (a.alive ? 1 : 0) || (a.age_ms - b.age_ms); };
        peers.sort(bySeen);
        radios.sort(bySeen);
        var up = peers.filter(function(p) { return p.alive; }).length;
        var cnt = document.getElementById('fleetCount');
        if (cnt) cnt.textContent = peers.length ? (up + '/' + peers.length + ' up') : 'no nodes';
        var rc = document.getElementById('fleetRadioCount');
        if (rc) rc.textContent = radios.length ? (radios.length + ' heard') : 'none';
        var drc = document.getElementById('detRadioCount');
        if (drc) drc.textContent = radios.length;
        fleetFill(document.getElementById('fleetList'), peers, fleetNodeCard,
                  'No other nodes heard on the mesh yet. Press Ping Nodes to broadcast @ALL STATUS.');
        fleetFill(document.getElementById('fleetRadios'), radios, fleetRadioCard,
                  'No non-node senders heard.');
        fleetFill(document.getElementById('detRadios'), radios, fleetRadioCard,
                  'No non-node senders heard.');
        fleetPeers = peers;
      }
      var fleetPeers = [];
      function fleetNodeIds(peers) {
        return (peers || []).filter(function(p) { return !p.self && /^[A-Za-z0-9]{2,5}$/.test(p.id); })
          .sort(function(a, b) { return (b.alive ? 1 : 0) - (a.alive ? 1 : 0) || (a.age_ms - b.age_ms); })
          .map(function(p) { return p.id; });
      }
      function fleetNodeLabel(id) {
        var p = fleetPeers.find(function(x) { return x.id === id; });
        return id + (p && !p.alive ? ' (heard ' + fleetAge(p.age_ms) + ' ago)' : '');
      }
      function fleetFillSelect(sel, firstLabel) {
        if (!sel) return;
        var cur = sel.value;
        sel.innerHTML = '';
        [''].concat(fleetNodeIds(fleetPeers)).forEach(function(id) {
          var o = document.createElement('option');
          o.value = id;
          o.textContent = id ? fleetNodeLabel(id) : firstLabel;
          sel.appendChild(o);
        });
        sel.value = cur;
        if (sel.value !== cur) sel.value = '';
      }
      function fleetNodeOptions(sel, firstLabel) {
        if (!sel) return;
        fetch('/api/mesh').then(function(r) { return r.json(); }).then(function(d) {
          fleetPeers = (d && d.peers) || [];
          fleetFillSelect(sel, firstLabel);
        }).catch(fleetFetchFailed);
      }
      var PLAN_KINDS = [
        { v: 'device-scan', n: 'Device discovery', radio: true, ch: true },
        { v: 'target', n: 'Target scan', radio: true, ch: false },
        { v: 'drone', n: 'Drone RID', radio: false, ch: false }
      ];
      var planRowsData = [];
      function planRefresh() {
        fetch('/api/mesh').then(function(r) { return r.json(); }).then(function(d) {
          fleetPeers = (d && d.peers) || [];
          fleetFillSelect(document.getElementById('planListNode'), 'Pick a node');
          if (!planRowsData.length) planAddRow();
          else planRender();
        }).catch(fleetFetchFailed);
      }
      function planAddRow() {
        planRowsData.push({ node: '', kind: 'device-scan', radio: '0', ch: '', at: (schedNodeNow || '').slice(0, 16), mins: 60, rep: '86400', status: '' });
        planRender();
      }
      function planField(label, el) {
        var d = document.createElement('div');
        var l = document.createElement('label');
        l.style.fontSize = '11px';
        l.textContent = label;
        d.appendChild(l);
        d.appendChild(el);
        return d;
      }
      function planSelect(opts, val, aria, onch) {
        var s = document.createElement('select');
        s.setAttribute('aria-label', aria);
        opts.forEach(function(o) {
          var e = document.createElement('option');
          e.value = o[0];
          e.textContent = o[1];
          s.appendChild(e);
        });
        s.value = val;
        s.addEventListener('change', function() { onch(s.value); });
        return s;
      }
      function planInput(type, val, aria, onch, attrs) {
        var i = document.createElement('input');
        i.type = type;
        i.value = val;
        i.setAttribute('aria-label', aria);
        Object.keys(attrs || {}).forEach(function(k) { i.setAttribute(k, attrs[k]); });
        i.addEventListener('input', function() { onch(i.value); });
        return i;
      }
      function planRender() {
        var box = document.getElementById('planRows');
        if (!box) return;
        box.innerHTML = '';
        var reps = [...document.getElementById('schRep').options].map(function(o) { return [o.value, o.textContent]; });
        planRowsData.forEach(function(r, i) {
          var kind = PLAN_KINDS.find(function(k) { return k.v === r.kind; }) || PLAN_KINDS[0];
          var nodes = [['', 'This node']].concat(fleetNodeIds(fleetPeers).map(function(id) { return [id, fleetNodeLabel(id)]; }));
          if (!r.other && r.node && !nodes.some(function(n) { return n[0] === r.node; })) nodes.push([r.node, r.node]);
          nodes.push(['__other', 'Type a node ID']);
          var tag = 'Plan row ' + (i + 1) + ': ';
          var row = document.createElement('div');
          row.className = 'plan-row';
          row.appendChild(planField('Node', planSelect(nodes, r.other ? '__other' : r.node, tag + 'node', function(v) {
            r.other = v === '__other';
            r.node = r.other ? '' : v;
            planRender();
          })));
          if (r.other) row.appendChild(planField('Node ID', planInput('text', r.node, tag + 'node ID', function(v) { r.node = v.trim().toUpperCase(); }, { placeholder: '2-5 letters or digits', maxlength: '5' })));
          row.appendChild(planField('Scan', planSelect(PLAN_KINDS.map(function(k) { return [k.v, k.n]; }), r.kind, tag + 'scan', function(v) { r.kind = v; planRender(); })));
          if (kind.radio) row.appendChild(planField('Radio', planSelect([['0', 'Wi-Fi'], ['1', 'Bluetooth'], ['2', 'Both']], r.radio, tag + 'radio', function(v) { r.radio = v; })));
          if (kind.ch) row.appendChild(planField('Wi-Fi channels', planInput('text', r.ch, tag + 'Wi-Fi channels', function(v) { r.ch = v; }, { placeholder: 'Node setting', maxlength: '40' })));
          row.appendChild(planField('Start (node time)', planInput('datetime-local', r.at, tag + 'start', function(v) { r.at = v; })));
          row.appendChild(planField('Duration (min)', planInput('number', r.mins, tag + 'duration', function(v) { r.mins = parseInt(v, 10); }, { min: '1', max: '1440' })));
          row.appendChild(planField('Repeat', planSelect(reps, r.rep, tag + 'repeat', function(v) { r.rep = v; })));
          var st = document.createElement('div');
          st.className = 'plan-st';
          var msg = document.createElement('span');
          msg.textContent = r.status || 'Not sent yet';
          st.appendChild(msg);
          var del = document.createElement('button');
          del.type = 'button';
          del.className = 'btn icon-btn';
          del.title = 'Remove row';
          del.setAttribute('aria-label', 'Remove row ' + (i + 1));
          del.innerHTML = SCHED_TRASH;
          del.addEventListener('click', function() { planRowsData.splice(i, 1); planRender(); });
          st.appendChild(del);
          row.appendChild(st);
          box.appendChild(row);
        });
        if (!planRowsData.length) box.innerHTML = '<div class="sched-empty">No rows. Add one for each node and scan.</div>';
      }
      function planRequest(r) {
        var secs = Math.round(r.mins * 60);
        if (r.kind === 'drone') return { path: '/drone', body: 'secs=' + secs };
        if (r.kind === 'target') return { path: '/scan', body: 'mode=' + r.radio + '&secs=' + secs };
        var b = 'detection=device-scan&deviceScanMode=' + r.radio + '&secs=' + secs;
        var ch = r.ch.replace(/\s+/g, '');
        if (ch) b += '&ch=' + encodeURIComponent(ch) + '&split=1';
        return { path: '/sniffer', body: b };
      }
      async function planSend() {
        if (!planRowsData.length) { toast('Add a row first', 'error'); return; }
        var sent = 0;
        for (const r of planRowsData) {
          var ch = r.ch.replace(/\s+/g, '');
          if (r.other && !/^[A-Z0-9]{2,5}$/.test(r.node)) { r.status = 'Node ID is 2 to 5 letters or digits'; continue; }
          if (!(r.mins >= 1 && r.mins <= 1440)) { r.status = 'Duration must be 1 to 1440 minutes'; continue; }
          if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(r.at)) { r.status = 'Pick a start date and time'; continue; }
          if (ch && !/^\d{1,3}(,\d{1,3})*$/.test(ch)) { r.status = 'Write channels like 1,6,11'; continue; }
          var q = planRequest(r);
          try {
            var resp = r.node
              ? await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node: r.node, cmd: 'SCHED_ADD:' + r.at + '|' + r.rep + '|' + q.path + '|' + q.body }) })
              : await fetch('/schedule', { method: 'POST', body: new URLSearchParams({ now: Math.floor(Date.now() / 1000), at: r.at, period: r.rep, path: q.path, body: q.body }) });
            var t = await resp.text();
            r.pending = resp.ok && !!r.node;
            r.sentAt = Date.now();
            r.status = !resp.ok ? 'Not sent: ' + t : r.node ? 'Sent. Waiting for ' + r.node + ' to answer.' : t;
            if (resp.ok) sent++;
          } catch (e) {
            r.status = 'Not sent: this node did not answer';
          }
        }
        planRender();
        schedLoad();
        if (sent) toast('Plan sent: ' + sent + ' of ' + planRowsData.length + ' rows', 'success');
        planWatch(0);
      }
      function planWatch(n) {
        if (!planRowsData.some(function(r) { return r.pending; })) return;
        fetch('/api/fleet/replies').then(function(x) { return x.json(); }).then(function(rows) {
          planRowsData.forEach(function(r) {
            if (!r.pending) return;
            var since = Date.now() - r.sentAt;
            var hit = rows.filter(function(x) { return x.node === r.node && x.age_ms <= since && x.line.indexOf('SCHED_ACK:') === 0; }).pop();
            if (hit) {
              r.pending = false;
              r.status = hit.line.indexOf('SCHED_ACK:OK') === 0 ? 'On ' + r.node + '\'s schedule' : r.node + ' refused: ' + hit.line.slice(10);
            } else if (n >= 60) {
              r.pending = false;
              r.status = 'No answer from ' + r.node + ' yet. Check its schedule later with Show.';
            }
          });
          planRender();
          if (n < 60) setTimeout(function() { planWatch(n + 1); }, 3000);
        }).catch(fleetFetchFailed);
      }
      async function planList(nodeArg) {
        var sel = document.getElementById('planListNode');
        if (nodeArg) {
          fleetFillSelect(sel, 'Pick a node');
          if (![...sel.options].some(function(o) { return o.value === nodeArg; })) {
            var o = document.createElement('option');
            o.value = nodeArg;
            o.textContent = nodeArg;
            sel.appendChild(o);
          }
          sel.value = nodeArg;
        }
        var node = sel.value;
        var box = document.getElementById('planRemote');
        if (!node) { box.innerHTML = '<div class="sched-empty">Pick a node first. This node\'s schedule is listed above.</div>'; return; }
        var t0 = Date.now();
        var r = await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node: node, cmd: 'SCHED_LIST' }) });
        box.innerHTML = '<div class="sched-empty"></div>';
        if (!r.ok) { box.firstChild.textContent = 'Not sent: ' + (await r.text()); return; }
        box.firstChild.textContent = 'Asking ' + node + '...';
        planListWait(node, t0, 0);
      }
      function planListWait(node, t0, n) {
        fetch('/api/fleet/replies').then(function(x) { return x.json(); }).then(function(rows) {
          var since = Date.now() - t0;
          var mine = rows.filter(function(x) { return x.node === node && x.age_ms <= since; });
          var done = mine.some(function(x) { return x.line.indexOf('SCHED_LIST:') === 0; });
          if (!done && n < 30) { setTimeout(function() { planListWait(node, t0, n + 1); }, 2000); return; }
          planShowRemote(node, mine, done);
        }).catch(fleetFetchFailed);
      }
      function planShowRemote(node, rows, done) {
        var box = document.getElementById('planRemote');
        box.innerHTML = '';
        var items = rows.filter(function(x) { return x.line.indexOf('SCHED_ITEM:') === 0; });
        if (!items.length) {
          box.innerHTML = '<div class="sched-empty"></div>';
          box.firstChild.textContent = done ? 'Nothing scheduled on ' + node + '.' : 'No answer from ' + node + ' in 60 seconds.';
          return;
        }
        items.forEach(function(x) {
          var rest = x.line.slice(11);
          var c = rest.indexOf(':');
          var idx = rest.slice(0, c);
          var p = rest.slice(c + 1).split('|');
          var q = new URLSearchParams(p[3] || '');
          var key = p[2] === '/scan' ? 'target' : p[2] === '/drone' ? 'drone-detection' : q.get('detection');
          var row = document.createElement('div');
          row.className = 'sched-row';
          row.innerHTML = '<span class="card-ico"><svg viewBox="0 0 24 24">' + (TILE_ICONS[key] || '') + '</svg></span><b></b><small></small>' +
            '<button type="button" class="btn icon-btn" title="Remove" aria-label="Remove">' + SCHED_TRASH + '</button>';
          row.querySelector('b').textContent = schedLabel(p[2], q) + ' · ' + Math.round((+q.get('secs') || 0) / 60) + ' min';
          row.querySelector('small').textContent = (SCHED_REP[p[1]] || ('Every ' + Math.round(+p[1] / 3600) + ' hours')) + ' · ' + String(p[0] || '').replace('T', ' ');
          row.querySelector('button').addEventListener('click', function() { planDel(node, idx); });
          box.appendChild(row);
        });
      }
      async function planDel(node, idx) {
        var r = await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node: node, cmd: 'SCHED_DEL:' + idx }) });
        toast(r.ok ? 'Delete sent to ' + node : await r.text(), r.ok ? 'success' : 'error');
        if (r.ok) setTimeout(function() { planList(node); }, 4000);
      }
      async function fleetQuick(node, cmd) {
        var r = await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node: node, cmd: cmd }) });
        toast(r.ok ? (cmd === 'STOP' ? 'Stop sent to ' : 'Status asked of ') + node : await r.text(), r.ok ? 'success' : 'error');
        if (r.ok) setTimeout(fleetPoll, 4000);
      }
      function fleetShowSchedules(node) {
        switchPage('scan');
        var d = document.getElementById('fleetPlan');
        if (d) d.open = true;
        planList(node);
        if (d) d.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
      document.addEventListener('click', function(e) {
        var b = e.target.closest('[data-fleet-node]');
        if (!b) return;
        var node = b.getAttribute('data-fleet-node'), act = b.getAttribute('data-fleet-act');
        if (act === 'sched') fleetShowSchedules(node);
        else fleetQuick(node, act);
      });
      async function fleetCampaign(start) {
        var ids = [];
        document.querySelectorAll('#campNodes input:checked').forEach(function(c) { ids.push(c.value); });
        if (!document.getElementById('campNodes').childElementCount) ids = [''];
        var name = document.getElementById('campName').value.trim();
        if (!ids.length) { toast('Check at least one node', 'error'); return; }
        if (start && !/^[A-Za-z0-9_-]{1,23}$/.test(name)) { toast('Campaign name needs letters, digits, - or _', 'error'); return; }
        var done = [], failed = [];
        for (var i = 0; i < ids.length; i++) {
          var r;
          try {
            if (!ids[i]) {
              r = await fetch('/data-cfg', { method: 'POST', body: new URLSearchParams(start ? { campaign: name } : { stop: '1' }) });
            } else {
              r = await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node: ids[i], cmd: start ? 'CAMPAIGN_START:' + name : 'CAMPAIGN_STOP' }) });
            }
          } catch (e) { r = null; }
          var label = ids[i] || 'This node';
          (r && r.ok ? done : failed).push(label + (r && !r.ok ? ' (' + (await r.text()) + ')' : ''));
        }
        loadCampaigns();
        toast((done.length ? (start ? 'Started: ' : 'Stopped: ') + done.join('; ') : '') + (failed.length ? (done.length ? '. ' : '') + 'Failed: ' + failed.join('; ') : ''), failed.length ? 'error' : 'success');
      }
      function fleetFetchFailed(e) {
        console.warn('fleet: /api/mesh request failed', e);
      }
      function fleetPoll() {
        return fetch('/api/mesh').then(function(r) {
          if (!r.ok) throw new Error('HTTP ' + r.status);
          return r.json();
        }).then(fleetRender).catch(fleetFetchFailed);
      }
      function fleetPing() {
        var b = document.getElementById('fleetPingBtn');
        if (b) { b.disabled = true; b.textContent = 'Pinging...'; }
        fetch('/api/mesh/ping', { method: 'POST' }).then(function(r) {
          if (!r.ok) throw new Error('HTTP ' + r.status);
        }).catch(function(e) {
          console.warn('fleet: ping failed', e);
          toast('Mesh ping failed. Check that mesh is on.', 'error');
        }).then(function() {
          setTimeout(function() {
            fleetPoll();
            if (b) { b.disabled = false; b.textContent = 'Ping Nodes'; }
          }, 3000);
        });
      }
      function fleetClear() {
        fetch('/api/mesh/clear', { method: 'POST' }).then(function(r) {
          if (!r.ok) throw new Error('HTTP ' + r.status);
        }).catch(function(e) {
          console.warn('fleet: clear failed', e);
        }).then(fleetPoll);
      }
      function planOpen() {
        var s = document.getElementById('fleetPlan');
        return !!(s && s.open && pageActive('scan'));
      }
      setInterval(function() { if (pageActive('system') || pageActive('detect') || planOpen()) fleetPoll(); }, 5000);

      function setSec(b) {
        document.querySelectorAll('.set-nav-b').forEach(function(x) {
          x.classList.toggle('on', x === b);
          if (x === b) x.setAttribute('aria-current', 'true'); else x.removeAttribute('aria-current');
        });
        document.querySelectorAll('.set-sec').forEach(function(s) { s.classList.toggle('on', s.id === b.dataset.sec); });
        if (b.dataset.sec === 'setLook') ahApplyScheme();
      }

      function switchTab(tabName) {
        document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));
        event.target.classList.add('active');
        document.getElementById(tabName).classList.add('active');
      }

      async function ajaxForm(form, okMsg) {
        const fd = new FormData(form);
        if (form.id === 'f' || form.id === 'af') {
          if (privacyMode) { toast('Turn Privacy off to save the list', 'warning'); return false; }
          fd.set('list', String(fd.get('list') || '').split('\n').filter(l => !/XX:XX/i.test(l)).join('\n'));
        }
        try {
          const r = await fetch(form.action, {
            method: 'POST',
            body: fd
          });
          const t = await r.text();
          if (!r.ok) { toast(t || ('Error ' + r.status), 'warning'); return false; }
          toast(okMsg || t);
          return true;
        } catch (e) {
          toast('Error: ' + e.message);
          return false;
        }
      }

      async function load(attempt) {
        attempt = attempt || 0;
        try {
          const [exportResp, resultsResp] = await Promise.all([
            fetch('/export'),
            fetch('/results')
          ]);
          
          const text = await exportResp.text();
          document.getElementById('list').value = text;
          const lines = text.split('\n').filter(l => l.trim() && !l.startsWith('#'));
          document.getElementById('targetCount').innerText = lines.length + ' targets';
          
          const resultsText = await resultsResp.text();
          lastResultsText = resultsText;
          renderResults(resultsText);
          resultsSynced = true;
          loadEverSucceeded = true;
          refreshPcapList();

          loadNodeId();
          loadGpsManual();
          loadRFConfig();
          loadWiFiConfig();
          loadMeshInterval();
          loadDedupTtl();
        } catch (e) {
          console.error('[CONFIG] settings panel load failed:', e);
          if (attempt < 4) setTimeout(() => load(attempt + 1), 2000 * (attempt + 1));
        }
      }

      async function loadNodeId() {
        try {
          const r = await fetch('/node-id');
          const data = await r.json();
          document.getElementById('nodeId').value = data.nodeId;
          document.getElementById('footerNodeId').innerText = data.nodeId;
          window.__nodeId = data.nodeId;
          const dn = document.getElementById('diagNodeId'); if (dn) dn.innerText = data.nodeId;
        } catch (e) {}
      }

      async function loadGpsManual() {
        try {
          const d = await (await fetch('/gps-manual')).json();
          document.getElementById('gpsManLat').value = d.set ? d.lat : '';
          document.getElementById('gpsManLon').value = d.set ? d.lon : '';
          document.getElementById('gpsManState').innerText =
            d.using === 'live' ? 'Using GPS.' : d.using === 'manual' ? 'Using manual.' : 'No position.';
        } catch (e) {}
      }

      async function clearGpsManual() {
        try {
          const r = await fetch('/gps-manual', { method: 'POST', body: new URLSearchParams({ clear: '1' }) });
          toast(await r.text(), r.ok ? undefined : 'warning');
        } catch (e) { toast('Error: ' + e.message, 'warning'); }
        loadGpsManual();
      }
      
      function toggleCollapse(cardId) {
        const body = document.getElementById(cardId + 'Body');
        const icon = document.getElementById(cardId + 'Icon');
        
        if (!body) return;
        
        if (body.classList.contains('collapsed')) {
          body.classList.remove('collapsed');
          body.style.maxHeight = body.scrollHeight + 'px';
          if (icon) icon.classList.add('open');
        } else {
          body.style.maxHeight = body.scrollHeight + 'px';
          setTimeout(() => {
            body.classList.add('collapsed');
            body.style.maxHeight = '0';
          }, 10);
          if (icon) icon.classList.remove('open');
        }
      }

      async function loadRFConfig() {
          try {
            const r = await fetch('/rf-config');
            const cfg = await r.json();
            document.getElementById('globalRssiSlider').value = cfg.globalRssiThreshold || -95;
            document.getElementById('globalRssiValue').innerText = (cfg.globalRssiThreshold || -95) + ' dBm';
            document.getElementById('rfPreset').value = cfg.preset;
            document.getElementById('wifiChannelTime').value = cfg.wifiChannelTime;
            document.getElementById('wifiScanInterval').value = cfg.wifiScanInterval;
            document.getElementById('bleScanInterval').value = cfg.bleScanInterval;
            document.getElementById('bleScanDuration').value = cfg.bleScanDuration;
            document.getElementById('wifiChannels').value = cfg.wifiChannels || '1..14';
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(            const bandRow = document.getElementById('bandModeRow');
            const bandSel = document.getElementById('wifiBandMode');
            if (bandRow) bandRow.style.display = cfg.dualBand ? 'block' : 'none';
            if (bandSel && typeof cfg.bandMode !== 'undefined') bandSel.value = cfg.bandMode;
            document.getElementById('wifiChannels').placeholder = cfg.dualBand ? '1..11,36,149' : '1..11';
)HTML"
#endif
R"HTML(            if (cfg.rfEnv !== undefined) document.getElementById('rfEnv').value = cfg.rfEnv;
            
            // If custom not preset
            const customDiv = document.getElementById('customRFSettings');
            if (customDiv) {
              customDiv.style.display = 'block';
              setRFFieldsEditable(cfg.preset === 3);
            }
          } catch(e) { console.warn('rf-config load', e); }
          calRefresh();
      }

      async function saveRFEnv() {
        const fd = new FormData();
        fd.append('rfEnv', document.getElementById('rfEnv').value);
        try {
          const r = await fetch('/rf-config', { method: 'POST', body: fd });
          toast(r.ok ? 'RF environment saved' : 'Save failed', r.ok ? 'success' : 'error');
        } catch (e) { toast('Save failed: ' + e, 'error'); }
        calRefresh();
      }

      async function calRefresh() {
        const el = document.getElementById('calState');
        if (!el) return;
        try {
          const d = await (await fetch('/triangulate/calibrate')).json();
          if (d.running) {
            el.textContent = 'Calibrating now. Keep the reference device in place.';
            setTimeout(calRefresh, 3000);
            return;
          }
          const v = x => x === null ? 'none' : x + ' dBm';
          el.textContent = d.distance === null
            ? 'Not calibrated. Uses the RF environment setting.'
            : 'Calibrated at ' + d.distance + ' m. Signal at 1 m: Wi-Fi ' + v(d.wifiRssi0) + ', BLE ' + v(d.bleRssi0) + '.';
        } catch (e) { console.warn('calibration status', e); }
      }

      async function calStart() {
        const node = document.getElementById('calNode').value;
        const mac = document.getElementById('calMac').value.trim().toUpperCase();
        const dist = document.getElementById('calDist').value.trim();
        try {
          const r = node
            ? await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node, cmd: 'CALIBRATE:' + mac + ':' + dist }) })
            : await fetch('/triangulate/calibrate', { method: 'POST', body: new URLSearchParams({ mac, distance: dist }) });
          toast(await r.text(), r.ok ? 'success' : 'error');
        } catch (e) { toast('Calibration failed: ' + e, 'error'); }
        if (!node) calRefresh();
      }

      async function calReset() {
        const node = document.getElementById('calNode').value;
        if (!await ahConfirm('Clear the distance calibration on ' + (node || 'this node') + '?')) return;
        try {
          const r = node
            ? await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node, cmd: 'CALIBRATE_RESET' }) })
            : await fetch('/triangulate/calibrate/reset', { method: 'POST' });
          toast(await r.text(), r.ok ? 'success' : 'error');
        } catch (e) { toast('Reset failed: ' + e, 'error'); }
        if (!node) calRefresh();
      }

      function setRFFieldsEditable(editable) {
        ['wifiChannelTime','wifiScanInterval','bleScanDuration','bleScanInterval','wifiChannels'].forEach(function(id){
          const el = document.getElementById(id);
          if (el) { el.readOnly = !editable; el.style.opacity = editable ? '1' : '0.6'; }
        });
      }

      async function updateRFPresetUI() {
        const preset = parseInt(document.getElementById('rfPreset').value);
        const customDiv = document.getElementById('customRFSettings');

        if (!customDiv) return;

        customDiv.style.display = 'block';
        setRFFieldsEditable(preset === 3);
        
        if (preset <= 2) {
          const fd = new FormData();
          fd.append('preset', preset);
          
          try {
            await fetch('/rf-config', {method: 'POST', body: fd});
            await loadRFConfig();
          } catch(e) {
            console.error('Failed to apply preset:', e);
          }
        }
      }

      async function loadMeshInterval() {
        try {
          const r = await fetch('/mesh-interval');
          const data = await r.json();
          document.getElementById('meshInterval').value = data.interval;
        } catch(e) {
          console.error('[CONFIG] Failed to load mesh interval:', e);
        }
      }

      async function saveMeshInterval() {
        const interval = document.getElementById('meshInterval').value;
        if (interval < 1500 || interval > 30000) {
          toast('Interval: 1500 to 30000 ms.', 'error');
          return;
        }

        try {
          const r = await fetch('/mesh-interval', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'interval=' + interval
          });
          const data = await r.text();
          toast(data, 'success');
        } catch(e) {
          toast('Failed to save mesh interval', 'error');
        }
      }

      async function loadDedupTtl() {
        try {
          const r = await fetch('/mesh-dedup-ttl');
          const data = await r.json();
          document.getElementById('meshDedupTtl').value = data.ttl;
          const sd = document.getElementById('meshSessionDedup');
          if (sd) sd.checked = !!data.session;
          const info = document.getElementById('dedupCacheInfo');
          if (info) info.innerText = 'Cache: ' + data.count + ' MACs tracked' + (data.ttl == 0 ? ' (dedup DISABLED)' : '');
        } catch(e) {
          console.error('[CONFIG] loadDedupTtl failed:', e);
        }
      }

      async function saveDedupTtl() {
        const ttl = parseInt(document.getElementById('meshDedupTtl').value);
        if (isNaN(ttl) || ttl < 0 || ttl > 3600) {
          toast('Repeat filter: 0 to 3600 s.', 'error');
          return;
        }
        try {
          const r = await fetch('/mesh-dedup-ttl', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'ttl=' + ttl
          });
          const data = await r.text();
          toast(data, 'success');
          loadDedupTtl();
        } catch(e) {
          toast('Failed to save dedup TTL', 'error');
        }
      }

      async function clearDedup() {
        try {
          const r = await fetch('/mesh-dedup-clear', { method: 'POST' });
          const data = await r.text();
          toast(data, 'success');
          loadDedupTtl();
        } catch(e) {
          toast('Failed to clear dedup cache', 'error');
        }
      }

      async function loadSdRepair() {
        try {
          const d = await (await fetch('/sd-repair')).json();
          const cb = document.getElementById('sdAutoRepair');
          if (cb && document.activeElement !== cb) cb.checked = !!d.auto;
          const el = document.getElementById('sdRepairState');
          if (el) el.textContent = (d.mounted ? 'Card mounted' : 'Card not mounted') +
            (d.mountFailures ? ' · ' + d.mountFailures + ' failed mounts' : '') + (d.pending ? ' · repair queued' : '');
        } catch(e) {
          console.warn('loadSdRepair failed', e);
        }
      }

      async function saveSdAutoRepair() {
        const on = document.getElementById('sdAutoRepair').checked ? 1 : 0;
        try {
          const r = await fetch('/sd-repair', { method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: 'auto=' + on });
          toast(await r.text(), 'success');
        } catch(e) {
          toast('Failed to save SD auto-repair', 'error');
        }
      }

      async function sdRepairNow() {
        if (!await ahConfirm('Repair the SD card now? If it will not mount, the card is erased and rebuilt.')) return;
        try {
          const r = await fetch('/sd-repair', { method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: 'now=1' });
          toast(await r.text(), 'info');
          setTimeout(loadSdRepair, 4000);
        } catch(e) {
          toast('Failed to queue SD repair', 'error');
        }
      }

      async function saveSessionDedup() {
        const on = document.getElementById('meshSessionDedup').checked ? 1 : 0;
        try {
          const r = await fetch('/mesh-session-dedup', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'on=' + on
          });
          toast(await r.text(), 'success');
          loadDedupTtl();
        } catch(e) {
          toast('Failed to set session dedup', 'error');
        }
      }

      function togglePrivacy() {
        privacyMode = !privacyMode;
        localStorage.setItem('privacyMode', privacyMode ? '1' : '0');
        updatePrivacyBtn();
        if (lastResultsText) renderResults(lastResultsText);
        if (privacyMode) {
          applyPrivacyToElement(document.body);
          document.querySelectorAll('textarea').forEach(ta => { ta.value = privScrubText(ta.value); });
        } else {
          load();
          fetch('/allowlist-export').then(r => r.text()).then(t => { document.getElementById('wlist').value = t; }).catch(e => console.warn('allowlist reload failed', e));
        }
        refreshSentinelPrivacy();
        refreshDataTabPrivacy();
      }

      // Data-tab cells are formatted by fmtCell, so a toggle has to re-run the formatter
      function refreshDataTabPrivacy() {
        const sel = document.getElementById('dataSet');
        if (!sel || typeof DATA_SETS === 'undefined' || !DATA_SETS[sel.value]) return;
        if (typeof dataFiltered === 'undefined' || !dataFiltered || !dataFiltered.length) return;
        renderDataTable(DATA_SETS[sel.value]);
      }

      // Sentinel panes render from polled JSON, so a toggle must re-render them
      // rather than rely on the one-shot body walk above.
      function refreshSentinelPrivacy() {
        _incLastHtml = null;
        if (typeof loadIncidents === 'function') loadIncidents();
        if (typeof detTabActive === 'function' && detTabActive() && typeof detAllTicks === 'function') detAllTicks();
        if (typeof loadSentinelAnalysis === 'function' && document.getElementById('saArea')) loadSentinelAnalysis();
      }

      function privacyApply(el) {
        if (typeof privacyMode !== 'undefined' && privacyMode && el) applyPrivacyToElement(el);
      }

      function updatePrivacyBtn() {
        const eye = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
        const eyeOff = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.7 5.1A10.6 10.6 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-2.4 3.3"/><path d="M6.6 6.6A17.5 17.5 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="M2 2l20 20"/></svg>';
        document.documentElement.classList.toggle('priv-on', !!privacyMode);
        document.querySelectorAll('.privacy-toggle').forEach(btn => {
          btn.innerHTML = privacyMode ? eyeOff : eye;
          const tip = privacyMode ? 'Identifiers hidden. Tap to show' : 'Identifiers shown. Tap to hide';
          btn.title = tip;
          btn.setAttribute('aria-label', tip);
          btn.setAttribute('aria-pressed', privacyMode ? 'true' : 'false');
          btn.classList.remove('danger');
          btn.style.background = '';
          btn.style.borderColor = '';
          btn.style.color = '';
          if (privacyMode) {
            btn.classList.add('primary');
            btn.classList.remove('alt');
          } else {
            btn.classList.add('alt');
            btn.classList.remove('primary');
          }
        });
      }

      async function toggleMesh() {
        meshEnabled = document.getElementById('meshToggle').checked;
        updateMeshUI();
        try {
          const r = await fetch('/mesh', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'enabled=' + meshEnabled
          });
          const msg = await r.text();
          toast(msg, 'success');
        } catch(e) {
          toast('Failed to update mesh status', 'error');
          meshEnabled = !meshEnabled;
          updateMeshUI();
        }
      }
      
      function updateMeshUI() {
        const sw = document.getElementById('meshToggle');
        const controls = document.getElementById('meshControls');
        if (!sw) return;
        sw.checked = !!meshEnabled;
        if (controls) controls.style.display = meshEnabled ? 'block' : 'none';
      }
      
      async function toggleVibration() {
        vibrationEnabled = document.getElementById('vibToggle').checked;
        updateVibrationUI();
        try {
          const r = await fetch('/vibration', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'enabled=' + vibrationEnabled
          });
          const msg = await r.text();
          toast(msg, 'success');
        } catch(e) {
          toast('Failed to update vibration status', 'error');
          vibrationEnabled = !vibrationEnabled;
          updateVibrationUI();
        }
      }

      function updateVibrationUI() {
        const sw = document.getElementById('vibToggle');
        if (sw) sw.checked = !!vibrationEnabled;
      }

      function updateHbUI() {
        const cb = document.getElementById('hbEnabledCb');
        if (cb) cb.checked = hbEnabled;
      }

      async function toggleHb() {
        hbEnabled = document.getElementById('hbEnabledCb').checked;
        try {
          const r = await fetch('/mesh-hb', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'enabled=' + hbEnabled
          });
          const msg = await r.text();
          toast(msg, 'success');
        } catch(e) {
          toast('Failed to update heartbeat', 'error');
          hbEnabled = !hbEnabled;
          updateHbUI();
        }
      }

      function updateMeshcoreUI() {
        const cb = document.getElementById('meshcoreCb');
        if (cb) cb.checked = meshcoreOn;
      }

      async function toggleMeshcore() {
        meshcoreOn = document.getElementById('meshcoreCb').checked;
        try {
          const r = await fetch('/mesh-transport', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'meshcore=' + meshcoreOn
          });
          const msg = await r.text();
          toast(msg, 'success');
        } catch(e) {
          toast('Failed to change the mesh radio', 'error');
          meshcoreOn = !meshcoreOn;
          updateMeshcoreUI();
        }
      }

      async function saveHbInterval() {
        const minutes = parseInt(document.getElementById('hbIntervalInput').value);
        if (isNaN(minutes) || minutes < 1 || minutes > 60) { toast('Interval: 1 to 60 minutes.', 'error'); return; }
        try {
          const r = await fetch('/mesh-hb-interval', {
            method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'interval=' + minutes
          });
          toast(await r.text(), 'success');
        } catch(e) { toast('Failed to set interval', 'error'); }
      }

      async function saveRFConfig() {
        const preset = parseInt(document.getElementById('rfPreset').value);
        const threshold = parseInt(document.getElementById('globalRssiSlider').value);
        const fd = new FormData();
        
        fd.append('globalRssiThreshold', threshold);
        )HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(
        const bandRow = document.getElementById('bandModeRow');
        if (bandRow && bandRow.style.display !== 'none') {
          fd.append('bandMode', document.getElementById('wifiBandMode').value);
        }
)HTML"
#endif
R"HTML(
        if (preset === 3) {
          fd.append('wifiChannelTime', document.getElementById('wifiChannelTime').value);
          fd.append('wifiScanInterval', document.getElementById('wifiScanInterval').value);
          fd.append('bleScanInterval', document.getElementById('bleScanInterval').value);
          fd.append('bleScanDuration', document.getElementById('bleScanDuration').value);
          fd.append('wifiChannels', document.getElementById('wifiChannels').value);
        } else {
          fd.append('preset', preset);
        }
        
        try {
          const r = await fetch('/rf-config', {method: 'POST', body: fd});
          const msg = await r.text();
          toast(msg, 'success');
        } catch(e) {
          toast('Failed to save RF config', 'error');
        }
      }

      async function saveWiFiConfig() {
        const ssid = document.getElementById('apSsid').value.trim();
        const pass = document.getElementById('apPass').value;
        
        if (ssid.length === 0) {
          toast('Enter a network name.');
          return;
        }
        
        if (pass.length > 0 && pass.length < 8) {
          toast('Password must be at least 8 characters');
          return;
        }
        
        const fd = new FormData();
        fd.append('ssid', ssid);
        fd.append('pass', pass);
        fd.append('auth', document.getElementById('apAuth').value);
        fd.append('hidden', document.getElementById('apHidden').checked ? '1' : '0');
        fd.append('reach', document.getElementById('apReach').checked ? '1' : '0');

        try {
          const r = await fetch('/wifi-config', {method: 'POST', body: fd});
          const msg = await r.text();
          toast(msg);
        } catch(e) {
          toast('Error: ' + e.message);
        }
      }

      async function loadWiFiConfig() {
        try {
          const r = await fetch('/wifi-config');
          const cfg = await r.json();
          document.getElementById('apSsid').value = cfg.ssid;
          if (cfg.auth !== undefined) document.getElementById('apAuth').value = cfg.auth;
          if (cfg.hidden !== undefined) document.getElementById('apHidden').checked = !!cfg.hidden;
          if (cfg.reach !== undefined) document.getElementById('apReach').checked = !!cfg.reach;
          if (cfg.webPassSet) document.getElementById('webPass').placeholder = 'Set - enter 8-63 characters to change';
          if (cfg.webAuth !== undefined) document.getElementById('webAuth').checked = !!cfg.webAuth;
        } catch(e) {}
      }
      
      async function saveWebAuth() {
        const box = document.getElementById('webAuth');
        const cur = document.getElementById('webPassCur').value;
        if (!cur) {
          box.checked = !box.checked;
          toast('Enter the current web password first');
          return;
        }
        const fd = new FormData();
        fd.append('enabled', box.checked ? '1' : '0');
        fd.append('current', cur);
        try {
          const r = await fetch('/web-auth', {method: 'POST', body: fd});
          toast(await r.text());
          if (!r.ok) box.checked = !box.checked;
          else document.getElementById('webPassCur').value = '';
        } catch(e) {
          box.checked = !box.checked;
          toast('Error: ' + e.message);
        }
      }

      async function saveWebPass() {
        const pass = document.getElementById('webPass').value;
        if (pass.length < 8 || pass.length > 63 || pass.includes(':')) {
          toast('Web password: 8 to 63 characters, no colon.');
          return;
        }
        const cur = document.getElementById('webPassCur').value;
        if (!cur) {
          toast('Enter the current web password first');
          return;
        }
        const fd = new FormData();
        fd.append('pass', pass);
        fd.append('current', cur);
        try {
          const r = await fetch('/web-pass', {method: 'POST', body: fd});
          toast(await r.text());
          if (r.ok) {
            document.getElementById('webPass').value = '';
            document.getElementById('webPassCur').value = '';
          }
        } catch(e) {
          toast('Error: ' + e.message);
        }
      }

           
      async function saveBaselineTrilat() {
        const on = document.getElementById('baselineTrilat').checked;
        const secs = document.getElementById('baselineTrilatSecs').value;
        try {
          const r = await fetch('/baseline/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: `trilat=${on ? '1' : '0'}&trilatSecs=${encodeURIComponent(secs)}`
          });
          toast(r.ok ? (on ? 'New devices will be triangulated' : 'Triangulating new devices is off') : 'Save failed', r.ok ? 'success' : 'error');
        } catch (e) {
          toast('Save failed', 'error');
        }
      }

      async function loadBaselineAnomalyConfig() {
        try {
          const r = await fetch('/baseline/config');
          const data = await r.json();
          if (data.rssiThreshold !== undefined) {
            document.getElementById('baselineRssiThreshold').value = data.rssiThreshold;
          }
          if (data.baselineDuration !== undefined) {
            document.getElementById('baselineDuration').value = data.baselineDuration;
          }
          if (data.ramCacheSize !== undefined) {
            document.getElementById('baselineRamSize').value = data.ramCacheSize;
          }
          if (data.absenceThreshold !== undefined) {
            document.getElementById('absenceThreshold').value = data.absenceThreshold;
          }
          if (data.reappearanceWindow !== undefined) {
            document.getElementById('reappearanceWindow').value = data.reappearanceWindow;
          }
          if (data.rssiChangeDelta !== undefined) {
            document.getElementById('rssiChangeDelta').value = data.rssiChangeDelta;
          }
          if (data.trilat !== undefined) {
            document.getElementById('baselineTrilat').checked = !!data.trilat;
          }
          if (data.trilatSecs !== undefined) {
            document.getElementById('baselineTrilatSecs').value = data.trilatSecs;
          }
        } catch(error) {
          console.error('Error loading baseline config:', error);
        }
        
        try {
          const r = await fetch('/allowlist-export');
          const t = await r.text();
          document.getElementById('wlist').value = t;
          document.getElementById('allowlistCount').textContent = t.split('\n').filter(x => x.trim()).length + ' entries';
        } catch(error) {
          console.error('Error loading allowlist:', error);
        }
      }

      async function clearOldIdentities() {
        if (!await ahConfirm('Clear device identities older than 1 hour?')) return;
        try {
          const response = await fetch('/randomization/clear-old', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'age=3600'
          });
          const data = await response.text();
          toast(data, 'success');
        } catch (error) {
          toast('Error: ' + error, 'error');
        }
      }

      let baselineUpdating = false;
      function baselineResultsShown() {
        return /Baseline (Detection Results|not yet established)/.test(lastResultsText || '');
      }
      async function updateBaselineStatus() {
        if (baselineUpdating) return;
        const detectionMode = document.getElementById('detectionMode');
        const statusDiv = document.getElementById('baselineStatus');
        const picked = !!(detectionMode && detectionMode.value === 'baseline');
        if (!picked && radioBusyTask !== 'baseline' && !baselineResultsShown()) {
          if (statusDiv) statusDiv.style.display = 'none';
          if (baselineUpdateInterval) {
            clearInterval(baselineUpdateInterval);
            baselineUpdateInterval = null;
          }
          return;
        }
        baselineUpdating = true;
        try {
          const response = await fetch('/baseline/stats');
          const stats = await response.json();
          const statusDiv = document.getElementById('baselineStatus');
          const bodyDiv = document.getElementById('baselineStatusBody');
          if (!statusDiv || !bodyDiv) return;
          statusDiv.style.display = (stats.scanning || baselineResultsShown()) ? '' : 'none';
          let statusHTML = '';
          let progressHTML = '';
          if (stats.scanning && !stats.phase1Complete) {
            // Phase 1: Establishing baseline
            const progress = Math.min(100, (stats.elapsedTime / stats.totalDuration) * 100);
            statusHTML = '<div style="color:var(--succ);font-weight:bold;">⬤ Phase 1: Establishing Baseline...</div>';
            progressHTML = '<div style="margin-top:10px;">' + '<div style="display:flex;justify-content:space-between;margin-bottom:4px;font-size:11px;">' + '<span>Progress</span>' + '<span>' + Math.floor(progress) + '%</span>' + '</div>' + '<div style="width:100%;height:6px;background:var(--bord);border-radius:3px;overflow:hidden;">' + '<div style="height:100%;width:' + progress + '%;background:linear-gradient(90deg,#00cc66,var(--acc));transition:width 0.5s;"></div>' + '</div>' + '</div>';
          } else if (stats.scanning && stats.phase1Complete) {
            // Phase 2: Monitoring - add active status indicator
            statusHTML = '<div style="color:var(--acc);font-weight:bold;">⬤ Phase 2: Monitoring for Anomalies</div>';
            // Add elapsed time indicator for Phase 2
            const monitorTime = Math.floor(stats.elapsedTime / 1000);
            const monitorMins = Math.floor(monitorTime / 60);
            const monitorSecs = monitorTime % 60;
            progressHTML = '<div style="margin-top:10px;color:var(--succ);font-size:11px;">' + 'Active monitoring: ' + monitorMins + 'm ' + monitorSecs + 's' + '</div>';
          } else if (stats.established) {
            // Complete
            statusHTML = '<div style="color:var(--succ);">✓ Baseline Complete</div>';
          } else {
            statusHTML = '<div style="color:var(--mut);">' + (stats.totalDevices > 0 ? 'Baseline stopped during Phase 1' : 'Baseline not running') + '</div>';
          }
          let statsHTML = '';
          if (stats.scanning || stats.totalDevices > 0) {
            const cur = stats.totalDevices;
            const newBadge = (stats.scanning && cur > prevUniqueDevices && prevUniqueDevices > 0) ? ' <span style="color:var(--succ);font-size:10px;font-weight:normal;">(+' + (cur - prevUniqueDevices) + ' new)</span>' : '';
            statsHTML = '<div style="margin-top:12px;padding:10px;background:var(--surf);border:1px solid var(--bord);border-radius:8px;">' + '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;font-size:11px;">' + '<div>' + '<div style="color:var(--mut);">Wi-Fi Devices</div>' + '<div style="color:var(--txt);font-size:16px;font-weight:bold;">' + stats.wifiDevices + '</div>' + '<div style="color:var(--mut);font-size:10px;">' + stats.wifiHits + ' frames</div>' + '</div>' + '<div>' + '<div style="color:var(--mut);">BLE Devices</div>' + '<div style="color:var(--txt);font-size:16px;font-weight:bold;">' + stats.bleDevices + '</div>' + '<div style="color:var(--mut);font-size:10px;">' + stats.bleHits + ' frames</div>' + '</div>' + '<div>' + '<div style="color:var(--mut);">Total This Run</div>' + '<div style="color:var(--acc);font-size:16px;font-weight:bold;">' + cur + newBadge + '</div>' + '</div>' + '<div>' + '<div style="color:var(--mut);">Anomalies</div>' + '<div style="color:' + (stats.anomalies > 0 ? 'var(--dang)' : 'var(--txt)') + ';font-size:16px;font-weight:bold;">' + stats.anomalies + '</div>' + '</div>' + '</div>' + '</div>';
            const el = document.getElementById('uniqueDevices');
            if (el && stats.scanning) {
              if (cur > prevUniqueDevices && prevUniqueDevices > 0) {
                el.innerHTML = cur + ' <span style="color:var(--succ);font-size:11px;font-weight:normal;">(+' + (cur - prevUniqueDevices) + ' new)</span>';
                el.style.transition = 'color 0.3s';
                el.style.color = 'var(--succ)';
                setTimeout(() => { el.style.color = ''; }, 2000);
              } else {
                el.innerText = cur;
              }
            }
            prevUniqueDevices = cur;
          }
          setHtml(bodyDiv, statusHTML + progressHTML + statsHTML);
          if (stats.scanning && !stats.phase1Complete) window._watchSince = '';
          markBaselineUi(!!(stats.scanning && stats.phase1Complete));

          const saved = stats.savedDevices || 0;
          window._blSaved = saved;
          document.getElementById('baselineSavedRow').style.display = saved > 0 ? '' : 'none';
          document.getElementById('baselineSavedTxt').textContent = 'Saved baseline: ' + saved + (saved === 1 ? ' device' : ' devices');
          document.getElementById('baselineSavedInfo').textContent = 'Counts devices from all runs.' + (stats.scanning ? ' Stop the scan to clear it.' : '');
          const clearBtn = document.getElementById('baselineClearBtn');
          clearBtn.disabled = !!stats.scanning;
          clearBtn.style.opacity = stats.scanning ? '0.4' : '';
          // Polling from scan state
          if (stats.scanning && !baselineUpdateInterval) {
            baselineUpdateInterval = setInterval(updateBaselineStatus, 2000);
          } else if (!stats.scanning && baselineUpdateInterval) {
            clearInterval(baselineUpdateInterval);
            baselineUpdateInterval = null;
            prevUniqueDevices = 0;
          }
        } catch(error) {
          console.error('Status update error:', error);
        } finally {
          baselineUpdating = false;
        }
      }

      // Initial load
      updateBaselineStatus();
      // Poll every 2 seconds when not actively scanning
      setInterval(() => {
        if (!baselineUpdateInterval) updateBaselineStatus();
      }, 2000);

      async function resetBaseline() {
        const n = window._blSaved || 0;
        if (!await ahConfirm('Clear the saved baseline? This deletes ' + (n ? 'all ' + n + ' devices' : 'every device') + ' this node has learned. The next baseline starts from nothing.')) return;
        try {
          const response = await fetch('/baseline/reset', { method: 'POST' });
          const data = await response.text();
          toast(response.ok ? 'Saved baseline cleared' : (response.status === 409 ? 'Stop the scan before clearing the saved baseline' : data), response.ok ? 'success' : 'error');
          if (response.ok) resultsPoll(true);
          await updateBaselineStatus();
        } catch (error) {
          toast('Clearing the saved baseline failed: ' + error, 'error');
        }
      }

      function markBaselineUi(show) {
        document.getElementById('baselineMarkRow').style.display = show ? '' : 'none';
        [['markBaselineBtn', 'markBaselineHint'], ['markBaselineBtn2', 'markBaselineHint2']].forEach(function(ids) {
          const btn = document.getElementById(ids[0]);
          const hint = document.getElementById(ids[1]);
          btn.style.display = show ? 'inline-block' : 'none';
          hint.style.display = show ? '' : 'none';
          btn.textContent = window._watchSince ? 'Start over (since ' + window._watchSince + ')' : 'Compare from now';
          hint.textContent = window._watchSince
            ? 'Comparing since ' + window._watchSince + '. Results lists devices that showed up, left, or moved closer or away since then.'
            : 'Baseline is built. Compare from now marks this moment. Results then lists devices that show up, leave, or move closer or away after it.';
        });
      }

      async function markBaseline() {
        try {
          const response = await fetch('/baseline/mark', { method: 'POST' });
          const msg = await response.text();
          if (response.ok) {
            const t = nodeTime(Math.floor(Date.now() / 1000)).substring(11);
            window._watchSince = t;
            markBaselineUi(true);
            toast('Comparing from ' + t, 'success');
          } else {
            toast(msg, 'error');
          }
        } catch (error) {
          toast('Marker failed: ' + error, 'error');
        }
      }

      async function clearResults() {
        if (!await ahConfirm('Clear scan results?')) return;
        
        fetch('/clear-results', { method: 'POST' })
          .then(r => r.text())
          .then(() => {
            lastResultsText = '';
            window._resLastHtml = '';
            renderResults('');
            updateBaselineStatus();
            toast('Results cleared', 'info');
          })
          .catch(err => {
            console.error('Clear failed:', err);
            toast('Failed to clear results', 'error');
          });
      }
      
      let currentSort = 'default';
      let sortReverse = false;

      function applySorting() {
        currentSort = document.getElementById('sortBy').value;
        sortResultsDisplay();
      }

      // Shared scrubber: MACs, GPS pairs, labeled lat/lon (plain + JSON), map URLs, quoted SSIDs
      function privScrubText(s) {
        return String(s == null ? '' : s)
          .replace(/https?:\/\/\S*maps\S*/gi, 'REDACTED')
          .replace(/\b([A-F0-9]{2}:){5}[A-F0-9]{2}\b/gi, 'XX:XX:XX:XX:XX:XX')
          .replace(/-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}/g, 'REDACTED')
          .replace(/\b(lat|lon|latitude|longitude)("?\s*[:=]\s*)-?\d{1,3}\.\d+/gi, '$1$2REDACTED')
          .replace(/(probes:|AP=|SSID\s*[:=]\s*)~?"([^"]*)"/gi, (m, pre, ssid) => pre + '"' + ssidHash(ssid) + '"');
      }

      function applyPrivacyToElement(el) {
        // href carries the coordinates even when the link label is redacted
        el.querySelectorAll('a[href]').forEach(a => {
          const href = a.getAttribute('href') || '';
          if (/maps/i.test(href) || /-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}/.test(href)) {
            a.removeAttribute('href');
            a.removeAttribute('target');
            a.textContent = 'REDACTED';
            a.title = 'REDACTED';
          }
        });

        // Replace MACs, coordinates and quoted SSIDs in all text nodes
        const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, null, false);
        const textNodes = [];
        while (walker.nextNode()) textNodes.push(walker.currentNode);
        textNodes.forEach(node => {
          const p = node.parentNode && node.parentNode.nodeName;
          if (p === 'SCRIPT' || p === 'STYLE') return;
          node.nodeValue = privScrubText(node.nodeValue);
        });

        // Tooltips still hold the raw value the cell was built from
        el.querySelectorAll('[title]').forEach(elem => {
          const t = elem.getAttribute('title');
          const scrubbed = privScrubText(t);
          if (scrubbed !== t) elem.setAttribute('title', scrubbed);
        });

        el.querySelectorAll('.res-ident.name:not([data-ssid]):not([data-name])').forEach(elem => {
          elem.setAttribute('data-name', elem.textContent);
        });

        // Replace device names — <strong> whose parent div starts with "Name:"
        el.querySelectorAll('strong').forEach(strong => {
          if (strong.parentElement?.textContent.startsWith('Name:')) {
            strong.textContent = 'REDACTED';
          }
        });

        // Replace GPS coordinates — leaf divs containing only a float with 4+ decimals
        el.querySelectorAll('div').forEach(div => {
          if (div.children.length === 0 &&
              /^-?\d{1,3}\.\d{4,}$/.test(div.textContent.trim())) {
            div.textContent = 'REDACTED';
          }
        });

        // Redact SSIDs — all elements with data-ssid attribute
        el.querySelectorAll('[data-ssid]').forEach(elem => {
          const original = elem.getAttribute('data-ssid');
          const hashed = ssidHash(original);
          const sup = elem.querySelector('sup');
          if (sup) {
            const supText = sup.textContent;
            elem.textContent = '';
            elem.appendChild(document.createTextNode(hashed + ' '));
            const newSup = document.createElement('sup');
            newSup.textContent = supText;
            elem.appendChild(newSup);
          } else {
            elem.textContent = hashed;
          }
          elem.title = 'REDACTED';
        });

        // Redact device names — all elements with data-name attribute
        el.querySelectorAll('[data-name]').forEach(elem => {
          elem.textContent = ssidHash(elem.getAttribute('data-name'));
          elem.title = 'REDACTED';
        });

        // Redact AP responded SSIDs
        el.querySelectorAll('[data-ap-ssid]').forEach(div => {
          const strong = div.querySelector('strong');
          if (strong) strong.textContent = ssidHash(div.getAttribute('data-ap-ssid'));
        });

        el.querySelectorAll('[data-priv]').forEach(elem => {
          elem.textContent = 'REDACTED';
          elem.title = 'REDACTED';
        });
      }

      function ssidHash(ssid) {
        if (!ssid || ssid.length === 0) return '?';
        let h = 0x811c9dc5;
        for (let i = 0; i < ssid.length; i++) {
          h ^= ssid.charCodeAt(i);
          h = Math.imul(h, 0x01000193);
        }
        return 'net#' + ((h >>> 0) & 0xFFFF).toString(16).padStart(4, '0');
      }

      function trendShown() {
        return ahPref('ahTrend') !== '0';
      }

      function setTrendShown(on) {
        try { localStorage.setItem('ahTrend', on ? '1' : '0'); }
        catch(storageErr){ console.warn('setTrendShown: localStorage write failed (private mode?)', storageErr); }
        updateTrendBtn();
        if (lastResultsText) renderResults(lastResultsText);
      }

      function updateTrendBtn() {
        const b = document.getElementById('trendToggle');
        if (!b) return;
        b.checked = trendShown();
      }

      const infoI = t => '<button type="button" class="info-i" title="What this means" aria-label="What this means" data-tip="' + htmlEsc(t) + '"><i>i</i></button>';
      function infoPop(t) {
        const p = document.getElementById('infoPop'), tip = t && t.dataset.tip, same = !p.hidden && p._t === t;
        p.hidden = !tip || same;
        if (p.hidden) return;
        p._t = t;
        p.textContent = tip;
        const r = t.getBoundingClientRect(), mid = r.left + r.width / 2, w = document.documentElement.clientWidth;
        const x = Math.max(12, Math.min(mid - p.offsetWidth / 2, w - p.offsetWidth - 12));
        const up = r.bottom + p.offsetHeight + 12 > innerHeight && r.top > p.offsetHeight + 12;
        p.classList.toggle('up', up);
        p.style.cssText = `left:${x + scrollX}px;top:${(up ? r.top - p.offsetHeight - 4 : r.bottom + 4) + scrollY}px;--x:${mid - x}px`;
      }
      document.addEventListener('click', e => {
        const t = e.target.closest && e.target.closest('[data-tip]');
        if (t) { e.preventDefault(); e.stopPropagation(); }
        infoPop(t);
      }, true);
      document.addEventListener('keydown', e => { if (e.key === 'Escape') infoPop(); });

      document.addEventListener('DOMContentLoaded', () => {
        updateTrendBtn();
      });

      function cardClassOf(el) {
        const b = el.querySelector('.res-badge.cls[title]');
        return b ? b.getAttribute('title').split(':')[0] : '';
      }

      function cmpClass(x, y) {
        return (!x) - (!y) || x.localeCompare(y);
      }

      function toggleSortOrder() {
        sortReverse = !sortReverse;
        sortResultsDisplay();
      }

      const SORT_KEY = { 'rssi-desc': 'rssi', 'rssi-asc': 'rssi', 'confidence-desc': 'confidence', 'sessions-desc': 'sessions', 'lastseen-asc': 'lastSeen', 'name-asc': 'name', 'type-asc': 'deviceType', 'class-asc': 'devClass', 'channel-asc': 'channel' };

      function updateSortOptions() {
        const sel = document.getElementById('sortBy'), r = document.getElementById('r');
        if (!sel || !r) return;
        const { items, keys } = resSortItems(r);
        Array.from(sel.options).forEach(o => {
          const k = SORT_KEY[o.value];
          o.hidden = o.disabled = !!k && new Set(items.map(el => keys.get(el)[k])).size < 2;
        });
      }

      function sortResultsDisplay() {
        const resultsElement = document.getElementById('r');
        const sortSel = document.getElementById('sortBy');
        if (sortSel) currentSort = sortSel.value;
        if (!resultsElement || currentSort === 'default') return;
        const { items, keys } = resSortItems(resultsElement);
        if (!items.length) return;

        const cmpItems = (ea, eb) => {
          const a = keys.get(ea), b = keys.get(eb);
          if (a.isTarget !== b.isTarget) return a.isTarget ? -1 : 1;
          let cmp = 0;
          switch (currentSort) {
            case 'rssi-desc': cmp = b.rssi - a.rssi; break;
            case 'rssi-asc': cmp = a.rssi - b.rssi; break;
            case 'confidence-desc': cmp = b.confidence - a.confidence; break;
            case 'sessions-desc': cmp = b.sessions - a.sessions; break;
            case 'lastseen-asc': cmp = a.lastSeen - b.lastSeen; break;
            case 'name-asc': cmp = (a.name || a.mac).localeCompare(b.name || b.mac); break;
            case 'type-asc': cmp = a.deviceType.localeCompare(b.deviceType); break;
            case 'channel-asc': cmp = a.channel - b.channel; break;
            case 'class-asc': cmp = cmpClass(a.devClass, b.devClass) || b.rssi - a.rssi; break;
            default: cmp = 0;
          }
          if (cmp === 0) cmp = a.mac.localeCompare(b.mac);
          return sortReverse ? -cmp : cmp;
        };
        const sortInPlace = (els, cmp) => {
          const groups = new Map();
          els.forEach(el => {
            const p = el.parentElement;
            if (!groups.has(p)) groups.set(p, []);
            groups.get(p).push(el);
          });
          groups.forEach((list, parent) => {
            if (list.length < 2) return;
            const marker = document.createComment('s');
            parent.insertBefore(marker, list[0]);
            list.forEach(c => parent.removeChild(c));
            list.sort(cmp);
            list.forEach(c => parent.insertBefore(c, marker));
            parent.removeChild(marker);
          });
        };
        sortInPlace(items, cmpItems);

        const lead = new Map();
        Array.from(resultsElement.querySelectorAll('details.res-section:not(.res-track):not(.res-pinned)')).forEach(sec => {
          const first = Array.from(sec.querySelectorAll('.res-card, details.res-track, table.res-tbl tr')).find(el => keys.has(el));
          if (first) lead.set(sec, first);
        });
        sortInPlace(Array.from(lead.keys()), (a, b) => cmpItems(lead.get(a), lead.get(b)));
      }

      function resSortItems(resultsElement) {
        const MAC_RE = /([0-9A-F]{2}(?::[0-9A-F]{2}){5})/i;
        const DBM_RE = /(-\d+)\s*dBm/;
        const cands = Array.from(resultsElement.querySelectorAll('.res-card, details.res-track, table.res-tbl tr'))
          .filter(el => !el.querySelector('th, table.res-tbl') && (MAC_RE.test(el.textContent) || DBM_RE.test(el.textContent) || el.hasAttribute('data-rssi')));
        const candSet = new Set(cands);
        const items = cands.filter(el => {
          for (let p = el.parentElement; p && p !== resultsElement; p = p.parentElement) if (candSet.has(p)) return false;
          return true;
        });

        const keys = new Map();
        items.forEach(el => {
          const t = el.textContent;
          const num = (attr, re, dflt) => {
            const a = el.getAttribute(attr);
            if (a !== null && a !== '') return parseInt(a, 10);
            const m = re ? t.match(re) : null;
            return m ? parseInt(m[1], 10) : dflt;
          };
          const nameEl = el.querySelector('[data-name], [data-ssid], .res-ident.name');
          const name = nameEl ? (nameEl.getAttribute('data-name') || nameEl.getAttribute('data-ssid') || nameEl.textContent).trim() : '';
          keys.set(el, {
            mac: (t.match(MAC_RE) || [])[1] || '',
            rssi: num('data-rssi', DBM_RE, -999),
            confidence: num('data-conf', /(\d+)%/, 0),
            sessions: num('data-sessions', null, 0),
            lastSeen: num('data-lastseen', null, 999999),
            channel: num('data-channel', /\bCH[ =:]?(\d+)/, 0),
            name,
            deviceType: el.getAttribute('data-type') || (/\bBLE\b/.test(t) ? 'BLE' : (/\bWi-?Fi\b/i.test(t) ? 'WiFi' : '')),
            devClass: cardClassOf(el),
            isTarget: el.getAttribute('data-target') === '1' || el.classList.contains('is-target')
          });
        });
        return { items, keys };
      }

      // Override the parseAndStyleResults to reset sort after reload
      const originalParseAndStyleResults = window.parseAndStyleResults;
      window.parseAndStyleResults = function(text) {
        const html = originalParseAndStyleResults.call(this, text);
        if (!privacyMode) return html;
        const temp = document.createElement('div');
        temp.innerHTML = html;
        applyPrivacyToElement(temp);
        return temp.innerHTML;
      };
      
      const scanTaskLabels = {
        scan: 'Target Scan', sniffer: 'Device Discovery', drone: 'Drone RID',
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        fpv: 'Analog FPV',
)HTML"
#endif
R"HTML(        blueteam: 'Deauth Detection', baseline: 'Baseline', randdetect: 'MAC Tracer',
        probedet: 'Probe Scanner', triangulate: 'Triangulate', csi: 'CSI Motion', pcap: 'Packet Capture'
      };
      const TASK_PICK = {
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        fpv: 'fpv-video',
)HTML"
#endif
R"HTML(        scan: 'target', triangulate: 'target', sniffer: 'device-scan', probedet: 'probe-scan',
        randdetect: 'randomization-detection', drone: 'drone-detection', baseline: 'baseline',
        blueteam: 'deauth', csi: 'csi-motion', pcap: 'pcap'
      };
      let _followedTask = '';
      function scanFollow(taskType) {
        const bar = document.getElementById('scanRunBar');
        if (bar) bar.style.display = taskType ? 'flex' : 'none';
        if (!taskType) { _followedTask = ''; return; }
        document.getElementById('scanRunName').textContent = (scanTaskLabels[taskType] || 'A scan') + ' is running.';
        if (_followedTask === taskType) return;
        _followedTask = taskType;
        const pick = TASK_PICK[taskType];
        const on = document.querySelector('#scanPicker .pick.on');
        if (pick && typeof selectScan === 'function' && (!on || on.dataset.v !== pick)) selectScan(pick);
      }
      let _scanBaseLabel = '', _scanEndTs = 0, _scanForever = false;
      function _fmtCountdown(sec) { sec = Math.max(0, Math.floor(sec)); const m = Math.floor(sec / 60), s = sec % 60; return m + ':' + (s < 10 ? '0' : '') + s; }
      function renderScanStatus() {
        const el = document.getElementById('scanStatus');
        if (!el || !el.classList.contains('active')) return;
        if (_scanForever || !_scanEndTs) { el.innerText = _scanBaseLabel; return; }
        el.innerText = _scanBaseLabel + ' · ' + _fmtCountdown((_scanEndTs - Date.now()) / 1000);
      }
      setInterval(renderScanStatus, 1000);
      function setScanStatus(label, state) {
        const el = document.getElementById('scanStatus');
        if (!el) return;
        _scanBaseLabel = label;
        el.classList.remove('idle', 'active', 'offline');
        if (state) el.classList.add(state);
        if (state !== 'active') { _scanEndTs = 0; _scanForever = false; }
        if (state !== 'active') document.querySelectorAll('#r .res-scanning').forEach(p => p.remove());
        el.innerText = label;
        renderScanStatus();
      }
      function updateMeshTxIndicator(diagText) {
        const el = document.getElementById('meshTxStatus');
        if (!el) return;
        const m = diagText.includes('Mesh: Enabled') ? diagText.match(/Mesh TX: draining (\d+)\/(\d+)/) : null;
        if (m) {
          el.innerText = 'Mesh TX ' + m[1] + '/' + m[2] + ' (cancel)';
          el.style.display = '';
          el.classList.add('active');
        } else {
          el.style.display = 'none';
          el.classList.remove('active');
        }
      }
      async function cancelMeshDrain() {
        try {
          const r = await fetch('/mesh-tx/cancel', { method: 'POST' });
          if (r.ok) toast('Mesh send queue cleared. The scan keeps running.', 'info');
          else toast('Cancel failed (' + r.status + ')', 'error');
        } catch (e) { toast('Cancel failed: ' + e, 'error'); }
        setTimeout(tick, 200);
      }
      function updateStatusIndicators(diagText) {
        const taskTypeMatch = diagText.match(/Task Type: ([^\n]+)/);
        const taskType = taskTypeMatch ? taskTypeMatch[1].trim() : 'none';
        const isScanning = diagText.includes('Scanning: yes');
        const isTriangulating = diagText.includes('Triangulating: yes');
        const detectionMode = document.getElementById('detectionMode')?.value;

        document.getElementById('clearOldBtn').style.display = (detectionMode === 'randomization-detection') ? 'inline-block' : 'none';
        document.getElementById('resetRandBtn').style.display = (detectionMode === 'randomization-detection') ? 'inline-block' : 'none';

        if (isScanning || isTriangulating) {
            if (diagText.includes('Stopping: yes')) {
                stopPending = true;
                if (!stopWatchActive) awaitStopConfirmed();
            }
            const triWaiting = isTriangulating && triIsCollecting(lastResultsText);
            const triPhase = isTriangulating ? triPhaseLabel(lastResultsText) : '';
            scanFinishing = !isTriangulating && diagText.includes('Finishing: yes');
            if (scanFinishing) document.querySelectorAll('#r .res-scanning').forEach(p => p.remove());
            const label = stopPending ? 'Stopping'
                        : scanFinishing ? 'Saving'
                        : triPhase ? triPhase
                        : triWaiting ? 'Waiting for nodes'
                        : (scanTaskLabels[taskType] || (isTriangulating ? 'Triangulate' : 'Scanning'));
            const remMatch = diagText.match(/Scan remaining: (\d+|forever)/);
            if (stopPending || triWaiting || scanFinishing) { _scanForever = true; _scanEndTs = 0; }
            else if (remMatch && remMatch[1] !== 'forever') { _scanForever = false; _scanEndTs = Date.now() + parseInt(remMatch[1]) * 1000; }
            else { _scanForever = !!remMatch; _scanEndTs = 0; }
            setScanStatus(label, 'active');
            syncStopAllBtn();
            if (stopPending) setScanControlsStopping();

            const runTask = isScanning && taskType !== 'none' ? taskType : (isTriangulating ? 'triangulate' : '');
            scanFollow(runTask || 'other');
            if (!stopPending) {
                const stopLabel = 'Stop ' + (scanTaskLabels[runTask] || 'Scan');
                [document.querySelector('#s button'), document.getElementById('startDetectionBtn')].forEach(function(btn) {
                    if (!btn) return;
                    btn.textContent = stopLabel;
                    btn.classList.remove('primary');
                    btn.classList.add('danger');
                    btn.type = 'button';
                    btn.disabled = false;
                    btn.onclick = stopScan;
                });
            }
        } else {
            scanFinishing = false;
            const isWithinGracePeriod = !stopPending && (Date.now() - lastScanStartTime) < 3000;

            if (!isWithinGracePeriod) {
                const wasBusy = radioBusy || stopPending;
                stopPending = false;
                radioBusy = false;
                radioBusyTask = '';
                setScanStatus('Idle', 'idle');
                resetScanControls();
                scanFollow('');
                const startScanBtn = document.querySelector('#s button');
                if (startScanBtn) startScanBtn.style.background = '';
                syncStopAllBtn();
                if (wasBusy) {
                    document.querySelectorAll('#r .res-scanning').forEach(el => el.remove());
                    resultsPoll(true);
                }
            }
        }

        if (diagText.includes('GPS: Locked')) {
            document.getElementById('gpsStatus').classList.add('active');
            var _gam = diagText.match(/GPS: Locked\s+~([\d.]+)m/);
            document.getElementById('gpsStatus').innerHTML = 'GPS Lock' + (_gam ? ' <span class="gps-acc">~' + _gam[1] + 'm</span>' : '');
        } else {
            document.getElementById('gpsStatus').classList.remove('active');
            document.getElementById('gpsStatus').innerText = 'GPS';
        }
        
      }
        
      function updateModeStatus() {
        // Header mode badge reflects the ACTUAL active radio (Active Radio from /diag),
        // not the planned scan-mode select. No-op kept for existing callers.
      }
      
      function _chipVal(field) {
        const el = document.querySelector('.field-row[data-field="' + field + '"] .chip.active');
        return el ? el.dataset.value : '';
      }
      function _setChipVal(field, value) {
        const row = document.querySelector('.field-row[data-field="' + field + '"]');
        if (!row) return;
        row.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
        const target = row.querySelector('.chip[data-value="' + value + '"]');
        if (target) target.classList.add('active');
      }
      document.addEventListener('click', (e) => {
        const chip = e.target.closest('.chip-row .chip');
        if (!chip) return;
        const row = chip.closest('.field-row');
        if (!row) return;
        row.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
        chip.classList.add('active');
      });
      async function loadVibScanConfig() {
        try {
          const r = await fetch('/vibration-scan', {cache:'no-store'});
          if (!r.ok) return;
          const d = await r.json();
          document.getElementById('vibScanEn').checked = !!d.enabled;
          document.getElementById('vibScanMode').value = d.mode;
          document.getElementById('vibScanDur').value = d.duration;
          document.getElementById('vibScanCd').value = d.cooldown;
          document.getElementById('vibScanPre').checked = !!d.preempt;
        } catch(e){ console.warn('vibscan load failed', e); }
      }
      async function saveVibScanConfig() {
        const fd = new URLSearchParams();
        fd.append('enabled', document.getElementById('vibScanEn').checked ? 1 : 0);
        fd.append('mode', document.getElementById('vibScanMode').value);
        fd.append('duration', document.getElementById('vibScanDur').value);
        fd.append('cooldown', document.getElementById('vibScanCd').value);
        fd.append('preempt', document.getElementById('vibScanPre').checked ? 1 : 0);
        try {
          const r = await fetch('/vibration-scan', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body: fd.toString()});
          toast(r.ok ? 'Vibration auto-scan saved' : 'Save failed', r.ok ? 'success' : 'error');
        } catch(e){ toast('Save failed', 'error'); }
      }
      async function saveAutoEraseConfig() {
      try {
        const enabled = document.getElementById('autoEraseEnabled').checked;
        const delay = _chipVal('autoEraseDelay');
        const cooldown = _chipVal('autoEraseCooldown');
        const vibrationsRequired = _chipVal('vibrationsRequired');
        const detectionWindow = _chipVal('detectionWindow');
        const setupDelay = _chipVal('setupDelay');

        console.log('[AUTOERASE] Sending:', {enabled, delay, cooldown, vibrationsRequired, detectionWindow, setupDelay});

        const fd = new FormData();
        fd.append('enabled', enabled);
        fd.append('delay', delay);
        fd.append('cooldown', cooldown);
        fd.append('vibrationsRequired', vibrationsRequired);
        fd.append('detectionWindow', detectionWindow);
        fd.append('setupDelay', setupDelay);
        fd.append('confirm', document.getElementById('eraseConfirm').value);

        const response = await fetch('/config/autoerase', {
          method: 'POST',
          body: fd
        });

        console.log('[AUTOERASE] Response status:', response.status);

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        const data = await response.text();
        console.log('[AUTOERASE] Success:', data);
        document.getElementById('autoEraseStatus').textContent = 'Config saved: ' + data;
        toast('Configuration saved', 'success');
        updateAutoEraseStatus();
      } catch (error) {
        console.error('[AUTOERASE] Error:', error);
        document.getElementById('autoEraseStatus').textContent = 'ERROR: ' + error.message;
        toast('Failed to save: ' + error.message, 'error');
      }
    }
      
      function rssiColorFor(rssi) {
        const v = parseInt(rssi);
        if (v >= -50) return 'hsl(145 60% 42%)';
        if (v >= -70) return 'var(--txt)';
        return 'hsl(0 0% 55%)';
      }

      function isRandomMac(mac) {
        if (!mac || mac.length < 2) return false;
        const b = parseInt(mac.substr(0, 2), 16);
        if (isNaN(b)) return false;
        return (b & 0x02) !== 0 && (b & 0x01) === 0;
      }

      let identityMap = {};
      let identityMapFetchedAt = 0;
      async function refreshIdentityMap(force) {
        const now = Date.now();
        if (!force && (now - identityMapFetchedAt) < 8000) return;
        identityMapFetchedAt = now;
        const r = await fetch('/api/identity-map').catch(err => { console.warn('identity-map fetch failed', err); return null; });
        if (!r || !r.ok) return;
        const j = await r.json().catch(err => { console.warn('identity-map parse failed', err); return null; });
        if (j) identityMap = j;
      }

      function identBadgeText(id) {
        if (!id) return '';
        id = esc(id);
        return '<span class="res-badge ident" title="Linked to identity ' + id + ' by randomization scanner">' + id + '</span>';
      }

      function identityBadge(mac) {
        if (!mac) return '';
        return identBadgeText(identityMap[mac.toUpperCase()]);
      }

      function randBadge(mac, rand) {
        const linked = identityBadge(mac);
        if (linked) return linked;
        if (!(rand === undefined ? isRandomMac(mac) : rand)) return '';
        return '<span class="res-badge rand" title="Randomized address">RAND</span>';
      }

      const CHIP_HUE = { BLE: 215, WiFi: 145,Open: 0, WEP: 0, WPA: 40, 'WPA/WPA2': 40 };
      function hueStyle(h) {
        return h >= 0 ? '--h:' + h : '--h:0;filter:saturate(0)';
      }
      function resChip(text, hue, tip) {
        return '<span class="res-badge' + (hue === undefined ? '' : ' hue" style="--h:' + hue) + '"' + (tip ? ' data-tip="' + esc(tip) + '"' : '') + '>' + text + '</span>';
      }
      function authChip(line) {
        const m = line.replace(/"[^"]*"/g, '""').match(/\sAUTH=(Open|WEP|WPA|WPA2|WPA\/WPA2|WPA2-EAP|WPA3|WPA2\/WPA3|WAPI|OWE|Other)(?=\s|$)/);
        return m ? resChip(m[1], CHIP_HUE[m[1]], 'Advertised security') : '';
      }
      function resMetric(val, unit, color, lab) {
        if (val === null || val === undefined || val === '') return '';
        return '<div class="res-metric"><span class="res-metric-val"' + (color ? ' style="color:' + color + '"' : '') + '>' + val + '<small>' + unit + '</small></span>' + (lab ? '<span class="res-metric-lab">' + lab + '</span>' : '') + '</div>';
      }
      function resItem(o) {
        let h = '<div class="res-card device-card' + (o.target ? ' target is-target' : '') + (o.cls ? ' ' + o.cls : '') + '" data-type="' + (o.type || '') + '" data-channel="' + (o.channel || '0') + '" data-target="' + (o.target ? '1' : '0') + '">';
        h += '<div class="res-row-main"><div class="res-id-line">';
        if (o.target) h += '<span class="res-badge target">TARGET</span>';
        if (o.name) h += '<strong class="res-ident name" data-name="' + esc(o.name) + '">' + esc(o.name) + '</strong>';
        h += '<span class="res-mac">' + o.mac + '</span></div><div class="res-meta">';
        if (o.type) h += resChip(o.type === 'BLE' ? 'BLE' : 'WiFi', CHIP_HUE[o.type === 'BLE' ? 'BLE' : 'WiFi']);
        h += randBadge(o.mac, o.rand);
        if (o.channel) h += resChip('CH ' + o.channel);
        h += (o.chips || '') + '</div>';
        h += o.metric !== undefined ? o.metric : resMetric(o.rssi, ' dBm', rssiColorFor(o.rssi));
        return h + '</div>' + (o.after || '') + '</div>';
      }

      function _resEmpty(msg, icon) {
        const svg = icon === 'ok'
          ? '<svg viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>'
          : '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>';
        return '<div class="res-empty">' + svg + '<div>' + msg + '</div></div>';
      }
      function _resStat(label, value, cls) {
        return '<div class="res-stat' + (cls ? ' ' + cls : '') + '"><div class="res-stat-lab">' + label +
          '</div><div class="res-stat-val">' + value + '</div></div>';
      }
      function _resKv(label, value, cls) {
        return '<div class="res-kv' + (cls ? ' ' + cls : '') + '"><div class="res-kv-lab">' + label +
          '</div><div class="res-kv-val">' + value + '</div></div>';
      }
      function _resScanPill(text) {
        const el = document.getElementById('scanStatus');
        return (!stopPending && !scanFinishing && el && el.classList.contains('active')) ? '<span class="res-scanning">Scanning</span>' : '';
      }

      function fleetSplit(text) {
        const i = text.indexOf('--- Fleet devices:');
        if (i < 0) return { local: text, devs: null, head: '' };
        const devs = new Map();
        let head = '';
        text.slice(i).split('\n').forEach(l => {
          if (l.startsWith('--- Fleet devices:')) { head = l.replace(/^-+\s*Fleet devices:\s*|\s*-+$/g, ''); return; }
          const m = l.match(/^FLEET (WiFi|BLE) ([0-9A-F:]{17}) CH=(\d+) SEEN=(\S+)(?: N:(.*))?$/);
          if (!m) return;
          const seen = m[4].split(';').map(s => { const p = s.split(':'); return { node: p[0], rssi: parseInt(p[1], 10), m: parseFloat(p[2]) }; });
          devs.set(m[2], { type: m[1], mac: m[2], ch: m[3] === '0' ? '' : m[3], name: m[5] || '', seen, used: false });
        });
        return { local: text.slice(0, i).replace(/\s+$/, ''), devs, head };
      }

      function fleetSeenChip(node, rssi, m) {
        return resChip(esc(node) + ' ' + rssi + ' dBm' + (m > 0 ? ' ~' + m + ' m' : ''), 200, 'Seen by ' + node + (m > 0 ? ', estimated distance from RSSI' : ''));
      }

      function fleetSeenChips(d, selfRssi, selfRange) {
        const me = window.__nodeId || '';
        let h = selfRssi !== undefined ? fleetSeenChip(me || 'This node', selfRssi, parseFloat(selfRange) || 0) : '';
        d.seen.forEach(s => { if (s.node !== me || selfRssi === undefined) h += fleetSeenChip(s.node, s.rssi, s.m); });
        return h;
      }

      function fleetSection(fx) {
        if (!fx.devs) return '';
        const rest = [...fx.devs.values()].filter(d => !d.used);
        if (!rest.length) return '';
        let h = '<div class="res-hero-title" style="margin:18px 0 12px;">Fleet Devices &mdash; ' + esc(fx.head) + '</div>';
        rest.forEach(d => {
          const best = Math.max(...d.seen.map(s => s.rssi));
          h += resItem({ mac: d.mac, name: d.name, type: d.type, channel: d.ch, rssi: best, chips: fleetSeenChips(d) });
        });
        return h;
      }

      function parseAndStyleResults(text) {
        const fx = fleetSplit(String(text || ''));
        window._fleetDevs = fx.devs;
        text = fx.local;
        if (!text || text.trim() === '' || text.includes('None yet') || text.includes('No scan data')) {
          const only = fleetSection(fx);
          return only || (_resEmpty('No scan data yet.') + '<div style="text-align:center;margin-bottom:16px;"><button class="btn primary" type="button" onclick="switchPage(\'scan\')">Start a scan</button></div>');
        }

        return resultsBody(text) + fleetSection(fx);
      }

      function resultsBody(text) {
        let html = '';

        if (/(^|\n)TRIANGULATING:/.test(text) && !text.includes('=== Triangulation Results')) {
          html = parseTriangulatingStatus(text);
        } else if (text.includes('=== Triangulation Results') || text.includes('Weighted GPS Trilateration')) {
          html = parseTriangulationResults(text);
        } else if(text.includes('MAC Randomization Detection Results')) {
          html = parseRandomizationResults(text);
        } else if (text.includes('Baseline not yet established') || text.includes('Baseline Detection Results')) {
          html = parseBaselineResults(text);
        } else if (text.includes('Deauth Detection Results') || text.includes('Deauth Attack Detection Results')) {
          html = parseDeauthResults(text);
        } else if (text.includes('Packet Capture -')) {
          html = parsePcapResults(text);
        } else if (text.includes('CSI Motion Detection')) {
          html = parseCsiResults(text);
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        } else if (text.startsWith('Analog FPV Scan')) {
          html = parseFpvResults(text);
)HTML"
#endif
R"HTML(        } else if (text.includes('Drone Detection Results')) {
          html = parseDroneResults(text);
        } else if (text.includes('Probes:') && text.includes('SSIDs:')) {
          html = parseProbeResults(text);
        } else if (text.includes('Target Hits:') || text.match(/^(WiFi|BLE)\s+[A-F0-9:]/m)) {
          html = parseDeviceScanResults(text);
        } else {
          html = '<div class="res-card"><pre style="margin:0;background:transparent;border:none;padding:0;white-space:pre-wrap;font-size:15px;line-height:1.6;">' + esc(text) + '</pre></div>';
        }

        return html;
      }

      function triPhaseLabel(text) {
        const msg = triStatusMessage(text);
        if (!msg) return '';
        if (/waiting for mesh nodes/i.test(msg)) return 'Contacting nodes';
        if (/nodes ready/i.test(msg)) return 'Starting scan';
        const prog = msg.match(/(\d+)\s*\/\s*(\d+)/);
        if (/collect/i.test(msg)) return prog ? ('Collecting ' + prog[1] + '/' + prog[2]) : 'Collecting reports';
        if (/final report/i.test(msg)) return 'Collecting reports';
        return '';
      }

      function triStatusMessage(text) {
        const m = String(text || '').match(/TRIANGULATING:\s*([^\n]*)/);
        return m ? m[1].trim() : '';
      }

      function triIsCollecting(text) {
        return /TRIANGULATING:[^\n]*(collect|final report)/i.test(String(text || ''));
      }

      function parseTriangulatingStatus(text) {
        const msg = triStatusMessage(text);
        const collecting = triIsCollecting(text);
        const title = collecting ? 'Waiting for other nodes to finish reporting'
                                 : 'Triangulation in progress';
        const svg = '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>';
        let html = '<div class="res-callout' + (collecting ? ' warn' : '') + '">' + svg +
                   '<div><div class="res-callout-title">' + title + '</div>' +
                   '<div class="res-callout-body">' + esc(msg || 'Working...') + '</div></div></div>';
        if (collecting) {
          const prog = msg.match(/(\d+)\s*\/\s*(\d+)/);
          if (prog) html += '<div class="res-card">' + _resStat('Reports in', prog[1] + ' / ' + prog[2]) + '</div>';
        }
        return html;
      }

      function parseTriangulationResults(text) {
        let html = '';
        const headerSection = text.split('---')[0];
        if (headerSection.includes('=== Triangulation Results ===')) {
          const targetMatch = headerSection.match(/Target MAC: ([A-F0-9:]+)/);
          const durationMatch = headerSection.match(/Duration: (\d+)s/);
          const elapsedMatch = headerSection.match(/Elapsed: (\d+)s/);
          const nodesMatch = headerSection.match(/Reporting Nodes: (\d+)/);

          html += '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
          html += '<svg viewBox="0 0 24 24"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>Triangulation Results</div></div>';
          if (targetMatch) html += '<div class="res-mac acc" style="margin-bottom:12px;"><span class="res-note-lab">Target</span>' + targetMatch[1] + randBadge(targetMatch[1]) + '</div>';
          html += '<div class="res-stats">';
          if (durationMatch) html += _resStat('Duration', durationMatch[1] + 's');
          if (elapsedMatch) html += _resStat('Elapsed', elapsedMatch[1] + 's');
          if (nodesMatch) html += _resStat('Nodes', nodesMatch[1]);
          html += '</div>';
          if (durationMatch && elapsedMatch) {
            const over = parseInt(elapsedMatch[1]) - parseInt(durationMatch[1]);
            if (over > 0) html += '<div class="res-note" style="margin-bottom:0;">' +
              '<span class="res-note-lab">Timing</span>' + durationMatch[1] + 's scanning, ' +
              over + 's mesh coordination.' + infoI('Elapsed is scan + coordination.') + '</div>';
          }
          html += '</div>';
        }

        if (text.includes('No Mesh Nodes Responding')) {
          html += '<div class="res-callout danger"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg><div><div class="res-callout-title">No Mesh Nodes Responding</div><div class="res-callout-body">No mesh nodes responded to the triangulation request. Check mesh connectivity.</div></div></div>';
        }
        if (text.includes('TRIANGULATION IMPOSSIBLE') || text.includes('none have GPS')) {
          html += '<div class="res-callout warn"><svg viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><div><div class="res-callout-title">Triangulation Impossible</div><div class="res-callout-body">Nodes responded but none have GPS coordinates. Enable GPS on at least 3 nodes.</div></div></div>';
        }
        if (text.includes('Insufficient GPS Nodes')) {
          html += '<div class="res-callout warn"><svg viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><div><div class="res-callout-title">Waiting for More GPS Nodes</div><div class="res-callout-body">Triangulation requires at least 3 GPS-equipped nodes. Collecting data...</div></div></div>';
        }

        const nodeSection = text.split('--- Node Reports ---')[1]?.split('---')[0];
        if (nodeSection) {
          html += '<details class="res-section" open><summary><span class="res-caret">&#9654;</span>Node Reports</summary><div class="res-section-body">';
          const nodeLines = nodeSection.split('\n').filter(l => l.trim() && l.includes(':'));
          nodeLines.forEach(line => {
            const nodeMatch = line.match(/^([^:]+):/);
            if (!nodeMatch) return;
            let rssiMatch = line.match(/Filtered=([-\d.]+)dBm/) || line.match(/RSSI=([-\d.]+)dBm/);
            const hitsMatch = line.match(/Hits=(\d+)/);
            const signalMatch = line.match(/Signal=([\d.]+)%/);
            if (!rssiMatch && !hitsMatch && !signalMatch) return;
            const nodeId = esc(nodeMatch[1].trim());
            const gpsMatch = line.match(/GPS=([-\d.]+),([-\d.]+)/);
            const hdopMatch = line.match(/HDOP=([\d.]+)/);
            const isGPS = gpsMatch !== null;
            const distMatch = line.match(/Dist=([\d.]+)m/);

            html += '<div class="res-card' + (isGPS ? ' ok' : '') + '"><div class="res-card-head"><div class="res-mac" style="font-family:inherit;">' + nodeId + '</div>';
            html += '<span class="res-badge ' + (isGPS ? 'ok' : '') + '">' + (isGPS ? 'GPS' : 'No GPS') + '</span></div>';
            html += '<div class="res-kvs">';
            if (rssiMatch) { const rv = parseFloat(rssiMatch[1]); const rc = rv > -60 ? 'var(--succ)' : rv > -75 ? 'var(--warn)' : 'var(--dang)'; html += '<div class="res-kv"><div class="res-kv-lab">RSSI</div><div class="res-kv-val" style="color:' + rc + '">' + rssiMatch[1] + '<small> dBm</small></div></div>'; }
            if (hitsMatch) html += _resKv('Hits', hitsMatch[1]);
            if (signalMatch) { const sv = parseFloat(signalMatch[1]); const sc = sv >= 70 ? 'var(--succ)' : sv >= 50 ? 'var(--warn)' : 'var(--dang)'; html += '<div class="res-kv"><div class="res-kv-lab">Quality</div><div class="res-kv-val" style="color:' + sc + '">' + signalMatch[1] + '%</div></div>'; }
            if (distMatch) html += _resKv('Distance', distMatch[1] + 'm');
            html += '</div>';
            if (isGPS) { html += '<div class="res-note"><span class="res-note-lab">Location</span><span data-priv style="font-family:ui-monospace,monospace;color:var(--acc);">' + gpsMatch[1] + ', ' + gpsMatch[2] + '</span>' + (hdopMatch ? ' &middot; HDOP <strong>' + hdopMatch[1] + '</strong>' : '') + '</div>'; }
            html += '</div>';
          });
          html += '</div></details>';
        }

        const validationSection = text.split('--- GPS-RSSI Distance Validation ---')[1]?.split('---')[0];
        if (validationSection) {
          html += '<details class="res-section" open><summary><span class="res-caret">&#9654;</span>GPS-RSSI Validation</summary><div class="res-section-body">';
          const valLines = validationSection.split('\n').filter(l => l.trim() && (l.includes('<->') || l.includes('Avg error')));
          valLines.forEach(line => {
            if (line.includes('<->')) {
              const ok = line.includes('✓');
              const cleanLine = esc(line.replace(/✓|✗/g, '').trim());
              html += '<div class="res-note ' + (ok ? '' : 'danger') + '"><span style="color:' + (ok ? 'var(--succ)' : 'var(--dang)') + ';font-weight:700;margin-right:8px;">' + (ok ? '✓' : '✗') + '</span>' + cleanLine + '</div>';
            } else if (line.includes('Avg error')) {
              const errorMatch = line.match(/([\d.]+)%/);
              const qualityMatch = line.match(/\(([^)]+)\)/);
              if (errorMatch) {
                const ev = parseFloat(errorMatch[1]);
                const ec = ev < 25 ? 'var(--succ)' : ev < 50 ? 'var(--warn)' : 'var(--dang)';
                html += '<div class="res-kv" style="border-color:' + ec + ';"><div class="res-kv-lab">Average Error</div><div class="res-kv-val" style="color:' + ec + ';">' + errorMatch[1] + '%</div>' + (qualityMatch ? '<div class="res-line" style="margin-top:4px;"><strong>' + esc(qualityMatch[1]) + '</strong></div>' : '') + '</div>';
              }
            }
          });
          html += '</div></details>';
        }

        const positionMatch = text.match(/ESTIMATED POSITION[^:]*:([\s\S]*?)(?:===|$)/);
        const positionSection = positionMatch ? positionMatch[1] : null;
        if (positionSection) {
          const latMatch = positionSection.match(/Latitude:\s*([-\d.]+)/);
          const lonMatch = positionSection.match(/Longitude:\s*([-\d.]+)/);
          const confMatch = positionSection.match(/Confidence:\s*([\d.]+)%/);
          const uncertaintyMatch = positionSection.match(/Uncertainty.*?±([\d.]+)m/);
          const methodMatch = positionSection.match(/Method:\s*([^\n]+)/);

          html += '<div class="res-card acc"><div class="res-mac" style="font-family:inherit;color:var(--acc);"><svg viewBox="0 0 24 24" width="18" height="18" style="stroke:var(--acc);fill:none;vertical-align:-3px;margin-right:6px;"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>Position Estimated</div>';
          if (latMatch && lonMatch) {
            html += '<div class="res-coord">';
            html += _resKv('Latitude', '<span class="mono" data-priv>' + latMatch[1] + '</span>');
            html += _resKv('Longitude', '<span class="mono" data-priv>' + lonMatch[1] + '</span>');
            html += '</div><div class="res-kvs">';
            if (confMatch) { const cv = parseFloat(confMatch[1]); const cc = cv >= 70 ? 'var(--succ)' : cv >= 50 ? 'var(--warn)' : 'var(--dang)'; html += '<div class="res-kv"><div class="res-kv-lab">Confidence</div><div class="res-kv-val" style="color:' + cc + '">' + confMatch[1] + '%</div></div>'; }
            if (uncertaintyMatch) html += _resKv('Uncertainty', '±' + uncertaintyMatch[1] + 'm');
            html += '</div>';
            if (methodMatch) html += '<div class="res-note"><span class="res-note-lab">Method</span>' + esc(methodMatch[1]) + '</div>';
            const mapsUrl = 'https://www.google.com/maps?q=' + latMatch[1] + ',' + lonMatch[1];
            html += '<div style="margin-top:12px;"><a href="' + mapsUrl + '" target="_blank" rel="noopener" class="res-cta"><svg viewBox="0 0 24 24"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>Open in Google Maps</a></div>';
          }
          html += '</div>';
        }
        return html;
      }

      function parseRandomizationResults(text) {
        const headerMatch = text.match(/Active Sessions: (\d+)/);
        const identitiesMatch = text.match(/Device Identities: (\d+)/);

        let html = '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
        html += '<svg viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>Randomized Device Tracer</div>' + _resScanPill(text) + '<button class="btn alt res-hero-act" type="button" onclick="resetRandomizationDetection()">Clear identities</button></div>';
        html += '<div class="res-stats">';
        if (headerMatch) html += _resStat('Active Sessions', headerMatch[1]);
        if (identitiesMatch) html += _resStat('Linked Identities', identitiesMatch[1]);
        const pendMatch = text.match(/Pending Sessions:\s*WiFi (\d+)\s+BLE (\d+)/);
        if (pendMatch) {
          html += _resStat('Pending Wi-Fi', pendMatch[1]);
          html += _resStat('Pending BLE', pendMatch[2]);
        }
        html += '</div></div>';

        const liveLines = [];
        text.split('\n').forEach(function(l) {
          const m = l.match(/^Live session:\s*([0-9A-Fa-f:]{17})\s+(WiFi|BLE)\s+probes=(\d+)\s+rssi=([-\d]+)(?:\s+ch=(\d+))?/);
          if (m) liveLines.push(m);
        });
        let liveHtml = '';
        if (liveLines.length) {
          const moreSess = text.match(/\.\.\. \(\+(\d+) more sessions\)/);
          liveHtml += '<div id="randLiveSessions">';
          liveHtml += '<details class="res-section" data-dkey="rand-live-sessions"><summary><span class="res-caret">&#9654;</span>Live sessions';
          liveHtml += '<span class="res-badge acc">' + liveLines.length + ' not yet linked</span></summary>';
          liveHtml += '<div class="res-section-body">';
          liveLines.forEach(function(m) {
            liveHtml += resItem({ mac: m[1].toUpperCase(), type: m[2], channel: m[5], rssi: m[4], chips: resChip(m[3] + ' probes') });
          });
          if (moreSess) liveHtml += '<div class="res-more">+ ' + moreSess[1] + ' more sessions</div>';
          liveHtml += '</div></details></div>';
        }

        const trackBlocks = text.split(/(?=Track ID:)/g).filter(b => b.includes('Track ID'));
        trackBlocks.forEach((block) => {
          const trackMatch = block.match(/Track ID:\s*([^\n]+)/);
          const typeMatch = block.match(/Type:\s*([^\n]+)/);
          const nameMatch = block.match(/Name:\s*([^\n]+)/);
          const ssidMatch = block.match(/SSID:\s*([^\n]+)/);
          const rssiMatch = block.match(/RSSI: avg ([-\d]+) dBm\s+min ([-\d]+)\s+max ([-\d]+)/);
          const probesMatch = block.match(/Probes:\s*(\d+)/);
          const macsMatch = block.match(/MACs linked:\s*(\d+)/);
          const confMatch = block.match(/Confidence:\s*([\d.]+)/);
          const sessionsMatch = block.match(/Sessions:\s*(\d+)/);
          const intervalConMatch = block.match(/Interval consistency:\s*([\d.]+)/);
          const rssiConMatch = block.match(/RSSI consistency:\s*([\d.]+)/);
          const channelsMatch = block.match(/Channels:\s*(\d+)/);
          const primaryChMatch = block.match(/^\s*Channel:\s*(\d+)\s*$/m);
          const signaturesMatch = block.match(/^\s*Signatures:\s*(.+?)\s*$/m);
          const seqTrackMatch = block.match(/Sequence tracking:\s*(.+)/);
          const firstSeenMatch = block.match(/First seen:\s*(\d+)s ago/);
          const lastSeenMatch = block.match(/Last seen:\s*(\d+)s ago/);
          const realMacMatch = block.match(/Real MAC:\s*([A-F0-9:]+)/);
          const vendorMatch = block.match(/^\s*Vendor:\s*(.+?)\s*$/m);
          const mfrDataMatch = block.match(/Mfr data:\s*([^\n]+)/);
          const macsListMatch = block.match(/MACs:\s*(.+)/);
          if (!trackMatch) return;

          const trackId = trackMatch[1].trim(), trackLabel = esc(trackId);
          const isBLE = typeMatch && typeMatch[1].trim() === 'BLE';
          const deviceType = isBLE ? 'BLE' : 'WiFi';
          const macCount = macsMatch ? macsMatch[1] : '0';
          const confidence = confMatch ? (parseFloat(confMatch[1]) * 100).toFixed(0) : '0';
          const anchorMacMatch = block.match(/Anchor MAC:\s*([A-F0-9:]+)/);
          const anchorMac = anchorMacMatch ? anchorMacMatch[1] : (macsListMatch ? macsListMatch[1].split(',')[0].trim() : '');
          const avgRssi = rssiMatch ? parseInt(rssiMatch[1]) : null;
          const rssiColor = avgRssi !== null ? rssiColorFor(avgRssi) : 'var(--mut)';
          const confVal = parseInt(confidence);
          const confColor = confVal >= 75 ? 'var(--succ)' : confVal >= 50 ? 'var(--warn)' : 'var(--dang)';

          html += '<details class="res-section res-track" data-type="' + deviceType + '" data-sessions="' + (sessionsMatch ? sessionsMatch[1] : '0') + '" data-lastseen="' + (lastSeenMatch ? lastSeenMatch[1] : '999999') + '" data-channel="' + (primaryChMatch ? primaryChMatch[1] : '0') + '">';
          html += '<summary>';
          html += '<span class="res-caret">&#9654;</span>';
          html += '<span class="res-track-id">';
          if (anchorMac) html += '<span class="res-mac acc">' + anchorMac + '</span>' + identBadgeText(trackId);
          html += '<span class="res-badge ' + (isBLE ? 'ble' : 'wifi') + '">' + deviceType + '</span>';
          if (primaryChMatch) html += '<span class="res-badge">CH ' + primaryChMatch[1] + '</span>';
          if (vendorMatch) html += '<span class="res-badge">' + esc(vendorMatch[1]) + '</span>';
          html += '</span>';
          html += '<div class="res-meta">';
          if (nameMatch) html += '<span>Name: <strong class="res-ident name" data-name="' + esc(nameMatch[1].trim()) + '">' + esc(nameMatch[1].trim()) + '</strong></span>';
          if (ssidMatch) html += '<span>SSID: <strong class="res-ident name" data-ssid="' + esc(ssidMatch[1].trim()) + '" style="color:var(--acc)">' + esc(ssidMatch[1].trim()) + '</strong></span>';
          html += '<span><strong>' + macCount + '</strong> MAC' + (macCount !== '1' ? 's' : '') + '</span>';
          html += '</div>';
          html += '<div class="res-metrics">';
          if (avgRssi !== null) html += '<div class="res-metric"><span class="res-metric-val" style="color:' + rssiColor + '">' + avgRssi + '<small> dBm</small></span></div>';
          html += '<div class="res-metric"><span class="res-metric-val" style="color:' + confColor + '">' + confidence + '<small>%</small></span><span class="res-metric-lab">Conf</span></div>';
          html += '</div></summary>';

          html += '<div class="res-track-body">';
          html += '<div class="res-kvs">';
          if (sessionsMatch) html += _resKv('Sessions', sessionsMatch[1]);
          if (probesMatch) html += _resKv('Probes', probesMatch[1]);
          if (rssiMatch) html += '<div class="res-kv"><div class="res-kv-lab">RSSI min/avg/max</div><div class="res-kv-val sm" style="color:' + rssiColor + '">' + rssiMatch[2] + ' / ' + rssiMatch[1] + ' / ' + rssiMatch[3] + ' dBm</div></div>';
          if (lastSeenMatch) { const a1 = firstSeenMatch ? resAbs(+firstSeenMatch[1]) : '', a2 = resAbs(+lastSeenMatch[1]); const seenTxt = (a2 ? (a1 ? a1 + ' &rarr; ' + a2 : a2) + ' &middot; ' : '') + (firstSeenMatch ? firstSeenMatch[1] + 's &rarr; ' + lastSeenMatch[1] + 's ago' : lastSeenMatch[1] + 's ago'); html += '<div class="res-kv"><div class="res-kv-lab">Seen</div><div class="res-kv-val sm">' + seenTxt + '</div></div>'; }
          if (intervalConMatch) html += _resKv('Interval Consistency', (parseFloat(intervalConMatch[1]) * 100).toFixed(0) + '%');
          if (rssiConMatch) html += _resKv('RSSI Stability', (parseFloat(rssiConMatch[1]) * 100).toFixed(0) + '%');
          if (channelsMatch) html += _resKv('Unique Channels', channelsMatch[1]);
          if (signaturesMatch) html += '<div class="res-kv"><div class="res-kv-lab">Signature</div><div class="res-kv-val sm">' + esc(signaturesMatch[1]) + '</div></div>';
          if (realMacMatch) html += '<div class="res-kv danger" style="grid-column:1/-1"><div class="res-kv-lab" style="color:var(--dang)">Real MAC Leaked</div><div class="res-kv-val mono" style="color:var(--dang)">' + realMacMatch[1] + '</div></div>';
          html += '</div>';

          if (seqTrackMatch) html += '<div class="res-note"><span class="res-note-lab">Sequence Tracking</span><span style="font-family:ui-monospace,monospace;">' + esc(seqTrackMatch[1].trim()) + '</span></div>';
          if (vendorMatch || mfrDataMatch) { html += '<div class="res-note"><span class="res-note-lab">Manufacturer</span>'; if (vendorMatch) html += '<strong>' + esc(vendorMatch[1].trim()) + '</strong>'; if (mfrDataMatch) html += ' <span style="font-family:ui-monospace,monospace;color:var(--mut);">' + esc(mfrDataMatch[1].trim()) + '</span>'; html += '</div>'; }
          html += '<div class="res-note ok" style="border-left-color:var(--succ);"><span class="res-note-lab">Track ID</span><span class="res-ident" style="color:var(--acc);">' + trackLabel + '</span></div>';

          if (macsListMatch) {
            const macsList = macsListMatch[1];
            const moreMatch = macsList.match(/\(\+(\d+) more\)/);
            const cleanMacs = macsList.replace(/\s*\(\+\d+ more\)/, '');
            const macs = cleanMacs.split(',').map(m => m.trim()).filter(m => m.length > 0);
            html += '<details class="res-rows" open style="margin-top:11px;"><summary class="res-rows-lab" style="list-style:none;cursor:pointer;margin-bottom:0;">MAC Addresses (' + (moreMatch ? macCount : macs.length) + ')</summary><div style="margin-top:8px;">';
            macs.forEach((mac) => {
              const isFirst = mac === anchorMac;
              html += '<div class="res-row"><span style="color:' + (isFirst ? 'var(--acc)' : 'var(--mut)') + '">' + mac + identBadgeText(trackId) + '</span>' + (isFirst ? '<span class="res-badge ok">Anchor</span>' : '') + '</div>';
            });
            if (moreMatch) html += '<div class="res-more">+ ' + moreMatch[1] + ' more</div>';
            html += '</div></details>';
          }
          html += '</div></details>';
        });
        const topMatch = text.match(/\.\.\. \(showing top (\d+) of (\d+) identities\)/);
        if (topMatch) html += '<div class="res-more" style="border:1px dashed var(--bord);border-radius:8px;padding:12px;">Showing top ' + topMatch[1] + ' of ' + topMatch[2] + ' identities</div>';
        html += liveHtml;
        return html;
      }

      function parseBaselineResults(text) {
        function tagBadges(line) {
          let t = '';
          t += classBadge(line);
          return t;
        }

        function makeDeviceCard(type, mac, rssi, channel, name, vendor, line) {
          return resItem({ mac, name: name !== 'Unknown' ? name : '', type, channel, rssi, chips: (line ? tagBadges(line) : '') + (vendor ? resChip(esc(vendor)) : '') });
        }

        let html = '';
        var isEstablishing = text.includes('Baseline not yet established');
        if (isEstablishing) {
          const devSection = text.split('=== BASELINE DEVICES (Cached in RAM) ===')[1];
          const deviceLines = devSection ? devSection.split('\n').filter(l => l.trim() && l.match(/^(WiFi|BLE)/)) : [];
          html += '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
          html += '<svg viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v6c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 11v6c0 1.66 4 3 9 3s9-1.34 9-3v-6"/></svg>Baseline</div>' + _resScanPill(text) + '</div>';
          html += '</div>';
          html += '<div class="baseline-marker" style="display:none;"></div>';
          if (deviceLines.length === 0) return html + _resEmpty('Cataloging devices…');
          html += deviceClassTable(deviceLines);
          deviceLines.forEach(line => {
            const m = line.match(/^(WiFi|BLE)\s+([A-F0-9:]+)\s+Avg:([-\d]+)dBm\s+Min:[-\d]+dBm\s+Max:[-\d]+dBm\s+Hits:(\d+)(?:\s+CH:(\d+))?(?:\s+"([^"]+)")?/);
            const bv = line.match(/\sV=([^"\n]+)$/);
            if (m) html += makeDeviceCard(m[1], m[2], m[3], m[5], m[6], bv ? bv[1].trim() : '', line);
          });
          return html;
        }

        const anomalyCountMatch = text.match(/Total anomalies: (\d+)/);
        const anomalyCount = anomalyCountMatch ? parseInt(anomalyCountMatch[1]) : 0;

        if (anomalyCount > 0) {
          html += '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
          html += '<svg viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>Baseline Anomalies</div>' + _resScanPill(text) + '</div>';
          const ANOM_KINDS = [['New', 200, /^New device/], ['Returned', 275, /^Device returned/], ['Moved', 25, /^Significant RSSI/]];
          const counts = { New: 0, Returned: 0, Moved: 0 };
          let rows = '';
          const anomalySection = text.split('=== ANOMALIES DETECTED ===')[1];
          if (anomalySection) {
            anomalySection.split('\n').filter(l => l.trim() && !l.includes('Total anomalies')).forEach(line => {
              const m = line.match(/^(WiFi|BLE)\s+([A-F0-9:]+)\s+RSSI:([-\d]+)dBm(?:\s+CH:(\d+))?(?:\s+"([^"]+)")?\s+-\s+(.+)$/);
              if (!m) return;
              const [_, type, mac, rssi, channel, name] = m;
              let reason = m[6];
              let anomVendor = '';
              const av = reason.match(/\sV=([^"\n]+)$/);
              if (av) { anomVendor = av[1].trim(); reason = reason.slice(0, av.index).trim(); }
              const tagAt = reason.search(/\sC=/);
              if (tagAt >= 0) reason = reason.slice(0, tagAt).trim();
              const k = ANOM_KINDS.find(x => x[2].test(reason)) || ['Anomaly', 0];
              if (counts[k[0]] !== undefined) counts[k[0]]++;
              const detail = k[0] === 'Moved' ? reason.replace(/^Significant RSSI change:\s*/, '') : (k[0] === 'Returned' ? reason.replace(/^Device returned after\s*/, 'after ') : '');
              rows += '<tr data-rssi="' + rssi + '"><td><span class="res-badge cls" style="--h:' + k[1] + '">' + k[0] + '</span></td>';
              rows += '<td>' + mac + randBadge(mac) + (name ? ' <strong class="res-ident name">' + esc(name) + '</strong>' : '') + '</td>';
              rows += '<td><span class="res-badge ' + (type === 'BLE' ? 'ble' : 'wifi') + '">' + type + '</span>' + (channel ? ' CH ' + channel : '') + '</td>';
              rows += '<td>' + tagBadges(line) + (anomVendor ? ' ' + esc(anomVendor) : '') + '</td>';
              rows += '<td style="color:' + rssiColorFor(rssi) + '">' + rssi + '</td><td>' + esc(detail) + '</td></tr>';
            });
          }
          html += '<div class="res-stats">' + _resStat('New', counts.New, 'danger') + _resStat('Returned', counts.Returned) + _resStat('Moved', counts.Moved) + '</div></div>';
          html += '<div class="res-card" style="overflow-x:auto"><table class="res-tbl"><tr><th>Event</th><th>Device</th><th>Radio</th><th>Class / Vendor</th><th>dBm</th><th>Detail</th></tr>' + rows + '</table></div>';
        } else {
          html += _resEmpty('No anomalies detected.', 'ok');
        }

        const sliceSection = text.split('=== SLICE A/B ===')[1];
        if (sliceSection) {
          const sl = sliceSection.split('\n');
          const num = re => { const m = sliceSection.match(re); return m ? m[1] : '0'; };
          const markerM = sliceSection.match(/Marker: (\d+)s/);
          const markAt = markerM ? Math.floor(markerM[1] / 60) + ':' + String(markerM[1] % 60).padStart(2, '0') : '';
          html += '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">Since ' + (window._watchSince || (markAt ? markAt + ' into the scan' : 'you pressed Compare from now')) + '</div></div>';
          html += '<div class="res-stats">' + _resStat('New here', num(/Only after: (\d+)/), 'danger') + _resStat('Gone', num(/Only before: (\d+)/)) + _resStat('Still here', num(/Both: (\d+)/)) + '</div></div>';
          sl.filter(l => /^SLICE-(NEW|GONE|MOVED)\s/.test(l)).forEach(line => {
            const m = line.match(/^SLICE-(NEW|GONE|MOVED)\s+(WiFi|BLE)\s+([A-F0-9:]+)(?:\s+A:([-\d]+)dBm)?(?:\s+B:([-\d]+)dBm)?(?:\s+Delta:([-+\d]+))?(?:\s+"([^"]+)")?/);
            if (!m) return;
            const [_, kind, type, mac, a, b, delta, name] = m;
            const sv = line.match(/\sV=([^"\n]+)$/);
            const label = kind === 'NEW' ? 'NEW HERE' : (kind === 'GONE' ? 'GONE' : (parseInt(delta) > 0 ? 'MOVING CLOSER' : 'MOVING AWAY'));
            const shown = b || a;
            html += resItem({ mac, name, type, cls: kind === 'NEW' ? 'alert' : '',
              chips: resChip(label, kind === 'NEW' ? 200 : (kind === 'GONE' ? 220 : 25)) + tagBadges(line) + (sv ? resChip(esc(sv[1].trim())) : ''),
              metric: resMetric(shown, ' dBm', rssiColorFor(shown), a && b ? a + ' → ' + b + ' dBm' : (b ? 'now' : 'last seen')) });
          });
        }

        const baselineSection = text.split('=== BASELINE DEVICES (Cached in RAM) ===')[1]?.split('===')[0];
        if (baselineSection) {
          const deviceLines = baselineSection.split('\n').filter(l => l.trim() && l.match(/^(WiFi|BLE)/));
          if (deviceLines.length > 0) {
            html += '<details class="res-section"><summary><span class="res-caret">&#9654;</span>Baseline Devices (' + deviceLines.length + ' cached)</summary><div class="res-section-body">' + deviceClassTable(deviceLines);
            deviceLines.forEach(line => {
              const m = line.match(/^(WiFi|BLE)\s+([A-F0-9:]+)\s+Avg:([-\d]+)dBm\s+Min:[-\d]+dBm\s+Max:[-\d]+dBm\s+Hits:(\d+)(?:\s+CH:(\d+))?(?:\s+"([^"]+)")?/);
              const bv = line.match(/\sV=([^"\n]+)$/);
              if (m) html += makeDeviceCard(m[1], m[2], m[3], m[5], m[6], bv ? bv[1].trim() : '', line);
            });
            html += '</div></details>';
          }
        }
        return html;
      }

      function parseDeauthResults(text) {
        let html = '';
        const durationMatch = text.match(/Duration: (.+)/);
        const deauthMatch = text.match(/Deauth frames: (\d+)/);
        const disassocMatch = text.match(/Disassoc frames: (\d+)/);
        const totalMatch = text.match(/Total attacks: (\d+)/);
        const targetsMatch = text.match(/Targets attacked: (\d+)/);

        html += '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
        html += '<svg viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>Deauth Attack Detection</div>' + _resScanPill(text) + '</div>';
        html += '<div class="res-stats">';
        if (durationMatch) html += _resStat('Duration', esc(durationMatch[1]));
        if (deauthMatch) html += _resStat('Deauth Frames', deauthMatch[1], parseInt(deauthMatch[1]) > 0 ? 'danger' : '');
        if (disassocMatch) html += _resStat('Disassoc Frames', disassocMatch[1], parseInt(disassocMatch[1]) > 0 ? 'danger' : '');
        if (totalMatch) html += _resStat('Total Attacks', totalMatch[1], parseInt(totalMatch[1]) > 0 ? 'danger' : '');
        if (targetsMatch) html += _resStat('Targets', targetsMatch[1]);
        html += '</div></div>';

        if (text.includes('No attacks detected')) {
          html += _resEmpty('No deauth attacks detected.', 'ok');
          return html;
        }

        const lines = text.split('\n');
        let currentTarget = null;
        let currentTargetHtml = '';
        let inSourcesList = false;

        function flush() {
          if (currentTarget) { html += currentTargetHtml + '</div></div>'; }
          currentTarget = null; currentTargetHtml = ''; inSourcesList = false;
        }

        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          const targetMatch = line.match(/^([A-F0-9:]+|\[BROADCAST\])\s+Total=(\d+)\s+Broadcast=(\d+)\s+Targeted=(\d+)\s+LastRSSI=([-\d]+)dBm\s+CH=(\d+)/);
          if (targetMatch) {
            flush();
            const [_, target, total, broadcast, targeted, rssi, channel] = targetMatch;
            const isBroadcast = target === '[BROADCAST]';

            currentTargetHtml = '<div class="res-card alert">';
            currentTargetHtml += '<div class="res-card-head"><div class="res-mac warn">' + target + (isBroadcast ? '<span class="res-badge warn">Broadcast Attack</span>' : randBadge(target)) + '</div></div>';
            currentTargetHtml += '<div class="res-kvs">';
            currentTargetHtml += _resKv('Total Attacks', '<span style="color:var(--dang)">' + total + '</span>');
            currentTargetHtml += _resKv('Broadcast', '<span style="color:var(--dang)">' + broadcast + '</span>');
            currentTargetHtml += _resKv('Targeted', '<span style="color:var(--warn)">' + targeted + '</span>');
            currentTargetHtml += '<div class="res-kv"><div class="res-kv-lab">Signal / Channel</div><div class="res-kv-val sm">' + rssi + ' dBm / CH' + channel + '</div></div>';
            currentTargetHtml += '</div>';
            currentTargetHtml += '<div class="res-rows"><div class="res-rows-lab">Attack Sources</div>';
            currentTarget = target;
            inSourcesList = true;
            continue;
          }

          if (inSourcesList && line.trim().startsWith('←')) {
            const sourceMatch = line.match(/← ([A-F0-9:]+) \((\d+)x\)/);
            if (sourceMatch) {
              currentTargetHtml += '<div class="res-row"><span>&larr; ' + sourceMatch[1] + randBadge(sourceMatch[1]) + '</span><span class="res-row-meta">' + sourceMatch[2] + ' attacks</span></div>';
            }
          }
          if (inSourcesList && line.trim().startsWith('...')) {
            const moreMatch = line.match(/\((\d+) more attackers\)/);
            if (moreMatch) currentTargetHtml += '<div class="res-more">+ ' + moreMatch[1] + ' more attackers</div>';
          }
          if (line.trim() === '' && currentTarget) flush();
        }
        flush();

        const finalMoreMatch = text.match(/\.\.\. \((\d+) more targets\)/);
        if (finalMoreMatch) html += '<div class="res-more" style="border:1px dashed var(--bord);border-radius:8px;padding:12px;">+ ' + finalMoreMatch[1] + ' more targets</div>';

        return html;
      }

      function parsePcapResults(text) {
        const radio = /Packet Capture - BLE/.test(text) ? 'BLE' : 'WiFi';
        const ch = (text.match(/Packet Capture - WiFi ch(\d+)/) || [])[1];
        const file = (text.match(/File: (\S+)/) || [])[1] || '';
        const frames = (text.match(/Frames: (\d+)/) || [])[1] || '0';
        const bytes = parseInt((text.match(/Bytes: (\d+)/) || [])[1] || '0', 10);
        const dropped = (text.match(/Dropped: (\d+)/) || [])[1] || '0';
        const elapsed = (text.match(/Elapsed: (\d+)s/) || [])[1] || '0';
        const name = file.substring(file.lastIndexOf('/') + 1);
        const icon = radio === 'BLE' ? PCAP_ICON_BLE : PCAP_ICON_WIFI;

        let html = '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
        html += '<span class="pcap-radio ' + (radio === 'BLE' ? 'ble' : 'wifi') + '">' + icon + '</span>';
        html += 'Packet Capture' + (ch ? ' &#183; channel ' + ch : '') + '</div>' + _resScanPill(text) + '</div>';
        html += '<div class="res-stats">';
        html += _resStat('Frames', Number(frames).toLocaleString());
        html += _resStat('Written', fmtBytes(bytes));
        html += _resStat('Elapsed', elapsed + '<small>s</small>');
        html += _resStat('Dropped', dropped, dropped === '0' ? 'ok' : 'warn');
        html += '</div>';
        html += '<div id="pcapFilesResCard" style="display:none;margin-top:14px;padding-top:12px;border-top:1px solid var(--bord);">';
        html += '<div class="pcap-files-head" onclick="pcapToggleList(\'Res\')">';
        html += '<span class="collapse-icon open" id="pcapFilesIconRes">&#9654;</span><span>Captures</span>';
        html += '<span class="pcap-count" id="pcapCountRes">0</span>';
        html += '<button type="button" class="btn danger" id="pcapDeleteAllBtnRes" onclick="event.stopPropagation();pcapDeleteAll()">Delete All</button></div>';
        html += '<div id="pcapFilesBodyRes"><div id="pcapFileListRes" class="pcap-list"></div></div></div>';
        html += '</div>';

        return html;
      }

)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(      function parseFpvResults(text) {
        const pick = (re, src) => (String(src === undefined ? text : src).match(re) || [])[1] || '';
        const failed = pick(/\nFailed: ([^\n]+)/);
        const sweeps = +pick(/Sweeps: (\d+)/) || 0;
        const found = +pick(/Transmitters: (\d+)/) || 0;
        const pill = _resScanPill(text);
        let html = '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title"><svg viewBox="0 0 24 24">' +
          TILE_ICONS['fpv-video'] + '</svg>Analog FPV Detection</div>' + pill + '</div>';
        if (failed) return html + '<div class="res-line">The scan stopped: ' + esc(failed) + '. Start it again.</div></div>';
        html += '<div class="res-stats fpv-stats">' + _resStat('Found', found, found ? 'warn' : '') + _resStat('Sweeps', sweeps) +
          _resStat('Sweep time', sweeps ? esc(pick(/Sweep time: ([\d.]+)/)) + '<small>s</small>' : '-') + '</div></div>';

        const live = new Set();
        const blocks = text.split(/\n(?=Channel )/).slice(1);
        let cards = '';
        blocks.forEach(block => {
          const m = block.match(/^Channel ([A-Z]\d): (\d+) MHz/);
          if (!m) return;
          const signal = +pick(/Signal: (\d+)/, block) || 0;
          const gone = pick(/State: (.+)/, block) === 'gone';
          if (!gone) live.add(m[2]);
          cards += '<div class="res-card ' + (gone ? 'fpv-gone' : 'acc') + '"><div class="res-row-main"><span class="res-id">' +
            '<span class="fpv-name">' + m[1] + '</span><span class="res-ident">' + m[2] + ' MHz</span></span>' +
            '<div class="res-meta"><span class="res-badge' + (gone ? '' : ' acc') + '">' + (gone ? 'Gone' : 'On air') + '</span></div>' +
            '<div class="res-metric"><span class="res-metric-val">' + signal + '<small>%</small></span><span class="res-metric-lab">' +
            (gone ? 'Last signal' : 'Signal') + '</span></div></div>' +
            '<div class="fpv-bar" style="--v:' + signal + '%"></div><div class="res-kvs">' +
            [['Strongest', /Peak: (.+)/], ['Clarity', /Clarity: (.+)/], ['First seen', /First seen: (.+)/], ['Last seen', /Last seen: (.+)/]]
              .map(k => '<div class="res-kv"><div class="res-kv-lab">' + k[0] + '</div><div class="res-kv-val sm">' + esc(pick(k[1], block)) + '</div></div>').join('') +
            '</div></div>';
        });
        if (cards) html += cards;
        else if (sweeps < 2 && pill) html += '<div class="res-card"><div class="res-line">Listening on 44 channels.' + infoI('A transmitter has to show up in two sweeps in a row before it is listed.') + '</div></div>';
        else html += _resEmpty('No analog video transmitters found. This scan is not for digital video such as DJI.', 'ok');

        let grid = '<b></b>';
        for (let i = 1; i <= 8; i++) grid += '<b class="top">' + i + '</b>';
        text.split('\n').forEach(line => {
          const row = line.match(/^([ABEFRL]):((?: \d+=[\dx-]+)+)$/);
          if (!row) return;
          grid += '<b>' + row[1] + '</b>';
          row[2].trim().split(' ').forEach((cell, i) => {
            const c = cell.split('=');
            const off = c[1] === 'x', none = c[1] === '-';
            const tip = row[1] + (i + 1) + ', ' + c[0] + ' MHz: ' + (off ? 'outside this radio\'s range' : none ? 'not measured yet' : c[1] + '% signal');
            grid += '<div class="fpv-ch' + (off ? ' off' : live.has(c[0]) ? ' on' : '') + '" title="' + tip + '" style="--v:' + (off || none ? 0 : +c[1]) + '%">' + c[0] + '<u></u></div>';
          });
        });
        html += '<div class="res-card"><div class="res-hero-title" style="margin-bottom:14px;">Channels' +
          infoI('Bar: signal on that channel, in MHz.\nHighlighted: transmitter on air.\nDashed: outside this radio\'s range.\nClarity: how steady the signal is. Below 40% counts as noise.') +
          '</div><div class="fpv-grid">' + grid + '</div></div>';
        return html;
      }

)HTML"
#endif
R"HTML(      function parseDroneResults(text) {
        let html = '';
        const totalMatch = text.match(/Total detections: (\d+)/);
        const uniqueMatch = text.match(/Unique drones: (\d+)/);

        html += '<div class="res-hero"><div class="res-hero-top"><div class="res-hero-title">';
        html += '<svg viewBox="0 0 24 24"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>Drone Detection</div>' + _resScanPill(text) + '</div>';
        html += '<div class="res-stats">';
        if (totalMatch) html += _resStat('Total Detections', totalMatch[1]);
        if (uniqueMatch) html += _resStat('Unique Drones', uniqueMatch[1]);
        html += '</div></div>';

        const droneBlocks = text.split(/(?=MAC:)/g).filter(b => b.includes('MAC:'));
        droneBlocks.map(esc).forEach(block => {
          const macMatch = block.match(/MAC: ([A-F0-9:]+)/);
          const uavMatch = block.match(/UAV ID: (.+)/);
          const typeMatch = block.match(/UA Type: (.+)/);
          const rssiMatch = block.match(/RSSI: ([-\d]+) dBm/);
          const locMatch = block.match(/Location: (.+)/);
          const altMatch = block.match(/Altitude MSL: (.+)/);
          const hgtMatch = block.match(/Height AGL: (.+)/);
          const speedMatch = block.match(/Speed: (.+?)  Vert: (.+)/);
          const hdgMatch = block.match(/Heading: (.+)/);
          const statusMatch = block.match(/Status: (.+)/);
          const opLocMatch = block.match(/Operator: ([-\d.]+), ([-\d.]+)/);
          const opTypeMatch = block.match(/Operator location type: (.+)/);
          const viaMatch = block.match(/Via: (.+)/);
          const altBaroMatch = block.match(/Altitude Baro: (.+)/);
          const hAccMatch = block.match(/Horiz accuracy: (.+)/);
          const vAccMatch = block.match(/Vert accuracy: (.+)/);
          const bAccMatch = block.match(/Baro accuracy: (.+)/);
          const sAccMatch = block.match(/Speed accuracy: (.+)/);
          const tAccMatch = block.match(/Time accuracy: (.+)/);
          const locTsMatch = block.match(/Location timestamp: (.+)/);
          const classMatch = block.match(/Classification: (.+)/);
          const areaMatch = block.match(/Operational area: (.+)/);
          const sysTsMatch = block.match(/System timestamp: (.+)/);
          const opIdMatch = block.match(/Operator ID: (.+)/);
          const descMatch = block.match(/Description: (.+)/);
          const authMatch = block.match(/Auth: type (\d+) ts (\d+)/);
          const seenMatch = block.match(/Last seen: (\d+)s ago( \(STALE\))?/);
          const isStale = !!(seenMatch && seenMatch[2]);
          if (!macMatch) return;

          html += '<div class="res-card ' + (isStale ? 'alert' : 'acc') + '">';
          html += '<div class="res-row-main"><span class="res-mac acc">' + macMatch[1] + randBadge(macMatch[1]) + '</span>';
          html += '<div class="res-meta">';
          if (uavMatch) html += '<span>UAV ID: <strong class="res-ident" data-priv>' + uavMatch[1] + '</strong></span>';
          if (typeMatch) html += '<span class="res-badge">' + typeMatch[1] + '</span>';
          if (viaMatch) html += '<span class="res-badge">via ' + viaMatch[1] + '</span>';
          if (isStale) html += '<span class="res-badge warn">Stale</span>';
          html += '</div>';
          if (rssiMatch) html += '<div class="res-metric"><span class="res-metric-val">' + rssiMatch[1] + '<small> dBm</small></span></div>';
          html += '</div>';

          const kvs = [];
          if (locMatch) {
            const lm = locMatch[1].match(/(-?\d+\.?\d*),\s*(-?\d+\.?\d*)/);
            kvs.push(['Location', '<span data-priv>' + (lm ? '<a href="https://www.google.com/maps?q=' + lm[1] + ',' + lm[2] + '" target="_blank" rel="noopener" style="color:var(--acc);text-decoration:underline;">' + locMatch[1] + '</a>' : locMatch[1]) + '</span>']);
          }
          if (altMatch) kvs.push(['Altitude MSL', altMatch[1]]);
          if (hgtMatch) kvs.push(['Height AGL', hgtMatch[1]]);
          if (speedMatch) kvs.push(['Speed', speedMatch[1] + ' <small style="color:var(--mut);font-weight:500;">(Vert ' + speedMatch[2] + ')</small>']);
          if (hdgMatch) kvs.push(['Heading', hdgMatch[1]]);
          if (statusMatch) kvs.push(['Status', statusMatch[1]]);
          if (altBaroMatch) kvs.push(['Altitude Baro', altBaroMatch[1]]);
          if (hAccMatch) kvs.push(['Horiz accuracy', hAccMatch[1]]);
          if (vAccMatch) kvs.push(['Vert accuracy', vAccMatch[1]]);
          if (bAccMatch) kvs.push(['Baro accuracy', bAccMatch[1]]);
          if (sAccMatch) kvs.push(['Speed accuracy', sAccMatch[1]]);
          if (tAccMatch) kvs.push(['Time accuracy', tAccMatch[1]]);
          if (locTsMatch) kvs.push(['Location timestamp', locTsMatch[1]]);
          if (classMatch) kvs.push(['Classification', classMatch[1]]);
          if (areaMatch) kvs.push(['Operational area', areaMatch[1]]);
          if (sysTsMatch) kvs.push(['System timestamp', sysTsMatch[1]]);
          if (seenMatch) kvs.push(['Last seen', (resAbs(+seenMatch[1]) ? resAbs(+seenMatch[1]) + ' · ' : '') + seenMatch[1] + 's ago' + (isStale ? '. No Remote ID for 120 s' : '')]);
          if (kvs.length) {
            html += '<div class="res-kvs g5">';
            kvs.forEach(k => html += '<div class="res-kv"><div class="res-kv-lab">' + k[0] + '</div><div class="res-kv-val sm">' + k[1] + '</div></div>');
            html += '</div>';
          }

          if (opLocMatch || opTypeMatch || opIdMatch || descMatch || authMatch) {
            html += '<div class="res-note"><span class="res-note-lab">Operator</span>';
            const bits = [];
            if (opLocMatch) bits.push('<strong data-priv>' + opLocMatch[1] + ', ' + opLocMatch[2] + '</strong>');
            if (opTypeMatch) bits.push('type <strong>' + opTypeMatch[1] + '</strong>');
            if (opIdMatch) bits.push('ID <strong class="res-ident" data-priv>' + opIdMatch[1] + '</strong>');
            if (descMatch) bits.push('<span data-priv>“' + descMatch[1] + '”</span>');
            if (authMatch) bits.push('Auth type ' + authMatch[1] + ', ts ' + authMatch[2]);
            html += bits.join(' &middot; ') + '</div>';
          }
          html += '</div>';
        });

        return html;
      }

      function parseProbeLine(raw) {
        const typeM = raw.match(/^(WiFi|BLE)\s+/);
        const isBLE = !!typeM && typeM[1] === 'BLE';
        const line = raw.replace(/^(WiFi|BLE)\s+/, '').trim();
        const macM = line.match(/([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})/);
        if (!macM) return null;
        const mac = macM[1].toUpperCase();
        const rssiM = line.match(/RSSI=(-?\d+)dBm/);
        const chM = line.match(/CH=(\d+)/);
        const countM = line.match(/(?:^|\s)x(\d+)(?:\s|$)/);
        const apM = line.match(/AP="([^"]*)"/);
        const apBssidM = line.match(/APBSSID=([0-9A-Fa-f:]+)/);
        const knownM = line.match(/\[KNOWN:seen=(\d+)\s+sessions=(\d+)\s+last=([^\]]+)\]/);
        const randomized = isRandomMac(mac) || /\bRand(?:omized)?\b/.test(line);
        let vendor = '';
        const vStop = '(?=\\s+(?:NAME="|probes:|AP="|APBSSID=|x\\d+\\b|\\[KNOWN:)|\\s*$)';
        const vBody = '([A-Za-z][A-Za-z0-9 .,&\'\\/-]*?)';
        let vm = line.match(new RegExp('CH=\\d+\\s+' + vBody + vStop));
        if (!vm) vm = line.match(new RegExp('RSSI=-?\\d+dBm\\s+' + vBody + vStop));
        if (vm && ['probes','AP','Rand','Randomized','RSSI','Unknown'].indexOf(vm[1].trim()) < 0) vendor = vm[1].trim();
        const nameM = line.match(/NAME="([^"]*)"/);
        const devName = nameM ? nameM[1] : '';
        const ssids = [];
        const probesM = line.match(/probes:((?:~?"[^"]*",?)+)/);
        if (probesM) { for (const m of probesM[1].matchAll(/(~?)"([^"]*)"/g)) ssids.push({ name: m[2], ghost: m[1] === '~' }); }
        return {
          mac, isBLE, rssi: rssiM ? rssiM[1] : null, ch: chM ? chM[1] : '', count: countM ? parseInt(countM[1]) : 1,
          vendor, devName, randomized, ssids, ap: apM ? apM[1] : '', apBssid: apBssidM ? apBssidM[1] : '',
          known: knownM ? { seen: knownM[1], sessions: knownM[2], last: knownM[3] } : null
        };
      }

      function groupProbeDevices(devs) {
        const groups = new Map();
        const broadcast = [];
        const grp = (name) => {
          if (!groups.has(name)) groups.set(name, { name, devices: [], anyPresent: false, apResponded: false, apBssid: '' });
          return groups.get(name);
        };
        for (const d of devs) {
          let placed = false;
          for (const s of d.ssids) {
            const g = grp(s.name);
            if (g.devices.indexOf(d) < 0) g.devices.push(d);
            if (!s.ghost) g.anyPresent = true;
            placed = true;
          }
          if (d.ap) {
            const g = grp(d.ap);
            if (g.devices.indexOf(d) < 0) g.devices.push(d);
            g.apResponded = true; g.anyPresent = true;
            if (d.apBssid && !g.apBssid) g.apBssid = d.apBssid;
            placed = true;
          }
          if (!placed) broadcast.push(d);
        }
        return { groups, broadcast };
      }

      const DETECTION_DESC = {
        'target': 'Scans for the MACs, OUIs and SSIDs in the Targets list.',
        'device-scan': 'Lists every Wi-Fi and BLE device in range, with signal strength and vendor.',
        'baseline': 'Learns which devices belong here, then alerts on anything new, returning, or moving.',
        'randomization-detection': 'Links rotating MAC addresses back to one device so randomization stops hiding it.',
        'deauth': 'Watches for deauth and disassoc attacks and fingerprints the tool behind them.',
        'drone-detection': 'Decodes drone Remote ID beacons over Wi-Fi and BLE, including operator position.',
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        'fpv-video': 'Finds drones and cameras that send analog video on 5.8 GHz. Not for digital video such as DJI, Walksnail or HDZero. Listens only and shows no picture.',
)HTML"
#endif
R"HTML(        'probe-scan': 'Captures the networks devices are searching for, which reveals where they have been.',
        'csi-motion': 'Detects movement in the area from how bodies disturb nearby Wi-Fi signals. Indoor only - outdoors needs the RadarNode (in development).',
        'pcap': 'Records the Wi-Fi or BLE traffic around you to SD, ready to open in Wireshark.'
      };
      function setDetectionDesc(mode) {
        const el = document.getElementById('detectionDesc');
        if (el) el.textContent = DETECTION_DESC[mode] || '';
      }
      function csiCellLabel(sec) {
        if (sec < 3600) return Math.max(1, Math.round(sec / 60)) + ' min';
        return Math.round(sec / 360) / 10 + ' hr';
      }
      let csiPick = -1;
      function heatShade(lvl, ev) {
        return lvl > 0 ? Math.min(7, 1 + Math.ceil(lvl * 6)) : (ev > 0 ? 1 : 0);
      }
      function csiHeatTap(ev) {
        const i = +ev.target.dataset.i;
        csiPick = (isNaN(i) || i === csiPick) ? -1 : i;
        if (window._csiJson) ev.currentTarget.outerHTML = csiHeatRender(window._csiJson);
      }
      function csiHeatRender(d, trig) {
        const heat = d.heat || [];
        if (!heat.length) return '';
        let cells = '', pick = '';
        const hotArr = d.hot || [];
        const evArr = d.ev || [];
        const sec = d.heatSec || 5;
        for (let i = 0; i < heat.length; i++) {
          const lvl = Math.max(0, Math.min(1, (heat[i] || 0) / 255));
          const hot = hotArr.length > i && !!hotArr[i];
          const ev = evArr.length > i ? (evArr[i] || 0) : (hot ? 1 : 0);
          const shade = heatShade(lvl, ev);
          const pct = Math.round(lvl * 100);
          const evTxt = ev ? ev + (ev === 1 ? ' event' : ' events') : 'quiet';
          const tip = evTxt + ' · ' + pct + '%';
          cells += '<i data-i="' + i + '" class="h' + shade + '" title="' + tip + '"' +
                   (i === csiPick ? ' style="outline:2px solid var(--txt);outline-offset:-2px"' : '') + '></i>';
          if (i === csiPick) {
            const t = new Date(Date.now() - (heat.length - i - 0.5) * sec * 1000);
            pick = '<div class="csi-pick"><b>~' + t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + '</b>' +
                   '<span class="csi-pk-ev' + (ev ? ' on' : '') + '">' + evTxt + '</span>' +
                   '<span class="csi-pk-bar"><u style="width:' + pct + '%"></u></span><span class="csi-pk-pct">' + pct + '%</span></div>';
          }
        }
        return '<div class="csi-heatwrap" onclick="csiHeatTap(event)"><div class="csi-heat">' + cells + '</div>' + pick +
               '<div class="csi-room-lab"><span>whole session &middot; ' + csiAgo(heat.length * sec * 1000) +
               '</span><span>' + csiCellLabel(sec) + ' per block</span></div></div>';
      }
      const csiHist = {};
      let csiRoom = [];
      let csiDetOpen = false;
      let csiLogOpen = false;
      function csiEpisodeRows(d) {
        const eps = d.episodes || [];
        if (!eps.length) return _resEmpty('No movement recorded yet.');
        let h = '<div class="res-list">';
        eps.forEach(e => {
          const parts = String(e.at || '').split(' ');
          const time = parts.length > 1 ? parts[1] : parts[0];
          const date = parts.length > 1 ? parts[0] : '';
          h += '<div class="res-card ' + (e.open ? 'csi-hit' : 'acc') + '"><div class="res-row-main">' +
            '<span class="res-id"><span class="res-mac"' + (e.open ? ' style="color:var(--csi-hit)"' : '') +
              '>' + time + '</span>' +
            (date ? '<span class="res-badge">' + date + '</span>' : '') +
            (e.open ? '<span class="res-badge acc">ongoing</span>' : '') + '</span>' +
            '<span class="res-meta"><span>' +
              (e.open ? 'still moving' : '<strong>' + csiAgo(e.dwell * 1000) + '</strong> of movement') +
            '</span></span>' +
            '<span class="res-metric"><span class="res-metric-val">' + (e.peak || 0).toFixed(1) +
              '<small>x</small></span><span class="res-metric-lab">peak</span></span>' +
            '</div></div>';
        });
        return h + '</div>';
      }
      function csiAgo(ms) {
        if (!ms) return '';
        const s = Math.round(ms / 1000);
        if (s < 60) return s + ' sec';
        const m = Math.round(s / 60);
        if (m < 60) return m + ' min';
        return Math.floor(m / 60) + 'h ' + (m % 60) + 'm';
      }
      function csiSpark(vals, trig, w, h, cls) {
        if (!vals || vals.length < 2) return '';
        const n = vals.length;
        const hi = Math.max(trig * 1.35, ...vals, trig * 2);
        const pt = (i, v) => (i * w / (n - 1)).toFixed(1) + ',' + (h - (v / hi) * h).toFixed(1);
        const line = vals.map((v, i) => pt(i, v)).join(' ');
        const ty = (h - (trig / hi) * h).toFixed(1);
        const last = vals[n - 1];
        return '<svg class="csi-spark ' + (cls || '') + '" viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none">' +
          '<polygon class="csi-fill" points="0,' + h + ' ' + line + ' ' + w + ',' + h + '"/>' +
          '<line x1="0" y1="' + ty + '" x2="' + w + '" y2="' + ty + '" class="csi-trig"/>' +
          '<polyline points="' + line + '"/>' +
          '<circle class="csi-dot" cx="' + (w - 1) + '" cy="' + (h - (last / hi) * h).toFixed(1) + '" r="2.6"/>' +
          '</svg>';
      }
      function parseCsiResults(text) {
        const d = window._csiJson;
        if (!d) return '<div class="res-card"><pre style="margin:0;background:transparent;border:none;padding:0;white-space:pre-wrap;font-size:15px;line-height:1.6;">' + esc(text) + '</pre></div>';

        const cal = /Calibrating still-state|Calibrating baseline/.test(text);
        const raw = d.links || [];
        const csiRatio = l => Math.max(0, l.sig || 0);
        const byRadio = {};
        raw.forEach(l => {
          const r = (l.mac || '').slice(0, 14);
          const cur = byRadio[r];
          if (!cur || csiRatio(l) > csiRatio(cur)) {
            byRadio[r] = Object.assign({}, l, { bssids: (cur ? cur.bssids : 0) + 1 });
          } else { cur.bssids++; }
        });
        const links = Object.values(byRadio);
        const trig = 1;
        const csiNeed = (d.usable || 0) >= 2 ? 2 : 1;
        const csiRanked = links.map(csiRatio).sort((a, b) => b - a);
        const act = csiRanked.length >= csiNeed ? csiRanked[csiNeed - 1] : 0;
        const moving = !!d.motion;
        const now = Date.now();
        const sinceMotion = (typeof d.sinceMotion === 'number') ? d.sinceMotion : -1;
        const upSec = d.uptime || 0;
        if (!cal) {
          csiRoom.push(act);
          if (csiRoom.length > 120) csiRoom.shift();
        }
        const pct = Math.min(100, Math.round((act / (trig * 2)) * 100));

        const blind = !cal && (d.armed === 0);

        let sub;
        if (cal) sub = 'Learning the empty baseline. Keep the area clear.';
        else if (blind) sub = (d.usable || 0) === 0
          ? 'No signal in range. Nothing can be detected.'
          : (d.usable + ' signal(s) in range, none armed yet. Nothing can be detected.');
        else if (moving) sub = 'Something is moving in range right now';
        else if (sinceMotion >= 0) sub = sinceMotion < 60 ? 'Last movement just now'
                                                          : 'Last movement ' + csiAgo(sinceMotion * 1000) + ' ago';
        else sub = 'Nothing has moved since this started';

        let h = '<div class="csi-state ' + (cal || blind ? 'cal' : (moving ? 'move' : 'still')) + '">' +
          '<div class="csi-state-l">' +
          '<div class="csi-state-word">' + (cal ? 'Setting up' : (blind ? 'Not detecting' : (moving ? 'Movement' : 'All quiet'))) + '</div>' +
          '<div class="csi-state-sub">' + sub + '</div>' +
          '<div class="csi-bar"><i style="width:' + pct + '%"></i><b style="left:50%"></b></div>' +
          '</div>' +
          '<div class="csi-state-r">' +
          '<div class="csi-exp" title="CSI motion detection is experimental - see the Limitations section in the README">experimental</div>' +
          '<div class="csi-act">' + (trig > 0 ? act / trig : 0).toFixed(2) + '<small>x</small></div>' +
          '<div class="res-metric-lab">movement</div></div>' +
          '</div>';

        h += '<div class="csi-room">' + csiSpark(csiRoom, trig, 600, 96, 'big') +
             '<div class="csi-room-lab"><span>movement over the last ' + csiAgo(csiRoom.length * 1000) + '</span>' +
             '<span>alert line</span></div>' + csiHeatRender(d, trig) + '</div>';

        h += '<div class="csi-stats">' +
          '<div class="res-stat"><div class="res-stat-lab">Triggered</div><div class="res-stat-val"' +
            '>' + (d.areaEvents || 0) + '</div></div>' +
          '<div class="res-stat"><div class="res-stat-lab">Last movement</div><div class="res-stat-val">' +
            (sinceMotion < 0 ? 'none yet' : (sinceMotion < 60 ? 'now' : csiAgo(sinceMotion * 1000))) + '</div></div>' +
          '<div class="res-stat"><div class="res-stat-lab">Running</div><div class="res-stat-val">' + csiAgo(upSec * 1000) + '</div></div>' +
          '</div>';

        h += '<details class="csi-det" id="csiLog"' + (csiLogOpen ? ' open' : '') +
             ' ontoggle="csiLogOpen=this.open"><summary>Movement log' +
             ((d.episodes && d.episodes.length) ? ' (' + d.episodes.length + ')' : '') +
             '</summary>' + csiEpisodeRows(d) + '</details>';

        if (!links.length) return h + _resEmpty('Listening. No usable signals in range yet.');

        h += '<details class="csi-det" id="csiDet"' + (csiDetOpen ? ' open' : '') +
             ' ontoggle="csiDetOpen=this.open"><summary>Technical detail</summary>' +
             '<div class="csi-tech">' + links.length + ' transmitter' + (links.length > 1 ? 's' : '') +
             ' on ch' + esc(String(d.channel)) + ' &middot; ' + (d.rate || 0).toFixed(0) + ' samples/sec</div>' +
             '<div class="res-list">';
        links.slice().sort((a, b) => csiRatio(b) - csiRatio(a)).forEach(l => {
          const k = l.mac;
          (csiHist[k] = csiHist[k] || []).push(csiRatio(l));
          if (csiHist[k].length > 60) csiHist[k].shift();
          h += '<div class="res-card ' + (l.motion ? 'csi-hit' : 'acc') + '"><div class="res-row-main">' +
            '<span class="res-id"><span class="res-mac"' +
            (l.motion ? ' style="color:var(--csi-hit)"' : '') + '>' + esc(l.mac) + '</span>' +
            (l.bssids > 1 ? '<span class="res-badge">' + l.bssids + ' ssids</span>' : '') + '</span>' +
            '<span class="res-meta">' + csiSpark(csiHist[k], trig, 200, 30) +
            '<span><strong>' + l.rssi + '</strong> dBm</span>' +
            '<span><strong>' + (l.rate || 0).toFixed(1) + '</strong> pkt/s</span>' +
            '<span><strong>' + (l.events || 0) + '</strong> hits</span>' +
            '</span>' +
            '<span class="res-metric"><span class="res-metric-val" style="color:' +
            (l.motion ? 'var(--csi-hit)' : 'var(--txt)') + '">' + csiRatio(l).toFixed(2) + '<small>x</small></span>' +
            '<span class="res-metric-lab">movement</span></span>' +
            '</div></div>';
        });
        return h + '</div></details>';
      }

      function renderProbeClientCard(d) {
        let chips = '';
        if (d.vendor && !d.randomized && !isRandomMac(d.mac)) chips += resChip(esc(d.vendor));
        if (d.count > 1) chips += resChip('x' + d.count);
        if (d.ap) chips += resChip('Client');
        if (d.known) chips += '<span class="res-badge known">Known</span>';
        let h = '';
        if (d.ssids.length > 1) {
          const shown = d.ssids.slice(0, 9), rest = d.ssids.length - shown.length;
          h += '<div class="res-tags res-tags-2row"><span class="res-tags-lab">Also probing</span>';
          h += shown.map(s => '<span class="res-tag res-tag-ssid' + (s.ghost ? ' away' : '') + '" data-ssid="' + esc(s.name) + '" title="' + esc(s.name) + '">' + esc(s.name) + '</span>').join('');
          if (rest > 0) h += '<span class="res-tag res-tag-more">+' + rest + '</span>';
          h += '</div>';
        }
        if (d.known) h += '<div class="res-sub"><span style="color:var(--c-known);">Seen <strong>' + d.known.seen + '</strong> times across <strong>' + d.known.sessions + '</strong> sessions</span> &middot; last: ' + d.known.last + '</div>';
        return resItem({ mac: d.mac, name: d.devName, type: d.isBLE ? 'BLE' : 'WiFi', channel: d.ch, rssi: d.rssi, cls: d.known ? 'acc' : '', chips, after: h });
      }

      function renderProbeGroups(devs) {
        const { groups, broadcast } = groupProbeDevices(devs);
        const arr = Array.from(groups.values()).sort((a, b) => b.devices.length - a.devices.length || a.name.localeCompare(b.name));
        let html = '';
        for (const g of arr) {
          const away = !g.apResponded && !g.anyPresent;
          const n = g.devices.length;
          html += '<details class="res-section" data-dkey="probe:' + esc(g.name) + '" open><summary><span class="res-caret">&#9654;</span>';
          html += '<span class="res-ident name" data-ssid="' + esc(g.name) + '">' + esc(g.name) + '</span>';
          html += '<span class="res-badge ' + (away ? 'warn' : 'acc') + '">' + n + ' client' + (n === 1 ? '' : 's') + '</span>';
          if (g.apResponded) html += '<span class="res-badge ok">AP present</span>';
          else if (away) html += '<span class="res-badge warn">Away</span>';
          if (g.apBssid) html += '<span class="res-ident">' + g.apBssid + '</span>';
          html += '</summary><div class="res-section-body">';
          for (const d of g.devices) html += renderProbeClientCard(d);
          html += '</div></details>';
        }
        if (broadcast.length) {
          const bBle = broadcast.filter(d => d.isBLE).length;
          const bWifi = broadcast.length - bBle;
          html += '<details class="res-section res-pinned" data-dkey="probe:broadcast" open><summary><span class="res-caret">&#9654;</span><span>Broadcast probes</span>';
          html += '<span class="res-badge">' + broadcast.length + ' device' + (broadcast.length === 1 ? '' : 's') + '</span>';
          if (bWifi) html += '<span class="res-badge">' + bWifi + ' Wi-Fi</span>';
          if (bBle) html += '<span class="res-badge acc">' + bBle + ' BLE</span>';
          html += '</summary><div class="res-section-body">';
          for (const d of broadcast) html += renderProbeClientCard(d);
          html += '</div></details>';
        }
        return html;
      }

      function parseProbeResults(text) {
        let html = '';
        savedDevicesLoaded = false;
        const lines = text.split('\n');
        const headerLine = lines[0] || '';
        const statsLine = lines[1] || '';
        const inProgress = headerLine.includes('IN PROGRESS');

        const devMatch = statsLine.match(/Devices:\s*(\d+)/);
        const probeMatch = statsLine.match(/Probes:\s*(\d+)/);
        const ssidMatch = statsLine.match(/SSIDs:\s*(\d+)/);
        const savedMatch = statsLine.match(/Saved:\s*(\d+)/);

        html += '<div class="res-hero">';
        html += '<div class="res-hero-top"><div class="res-hero-title">';
        html += '<svg viewBox="0 0 24 24"><path d="M4 11a9 9 0 0 1 9 9"/><path d="M4 4a16 16 0 0 1 16 16"/><circle cx="5" cy="19" r="1"/></svg>';
        html += 'Probe Detection</div>';
        html += _resScanPill(text);
        html += '</div><div class="res-stats">';
        if (devMatch) html += _resStat('Devices', devMatch[1]);
        if (probeMatch) html += _resStat('Probes', probeMatch[1]);
        if (ssidMatch) html += _resStat('SSIDs', ssidMatch[1]);
        if (savedMatch) html += _resStat('Saved', savedMatch[1]);
        html += '</div></div>';

        if (savedMatch && parseInt(savedMatch[1]) > 0) {
          html += '<div id="savedDevicesPanel" style="margin-bottom:14px;">';
          html += '<div style="display:flex;align-items:center;gap:8px;">';
          html += '<div id="savedDevicesToggle" onclick="toggleSavedDevices()" class="res-section" style="flex:1;cursor:pointer;padding:11px 14px;margin:0;">';
          html += '<div class="res-section-head">';
          html += '<span id="savedDevicesArrow" class="res-caret">&#9654;</span><span>Saved Devices (' + savedMatch[1] + ')</span></div></div>';
          html += '<button onclick="clearSavedDevices()" class="btn danger" style="padding:9px 14px;">Clear</button>';
          html += '</div>';
          html += '<div id="savedDevicesList" style="display:none;margin-top:10px;max-height:520px;overflow-y:auto;"></div>';
          html += '</div>';
        }

        let deviceLines = [];
        for (let i = 2; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line) continue;
          if (line.startsWith('SSIDs seen')) break;
          if (line.startsWith('WiFi') || line.startsWith('BLE')) deviceLines.push(line);
        }

        const devs = [];
        for (const line of deviceLines) { const d = parseProbeLine(line); if (d) devs.push(d); }
        if (devs.length > 0) html += renderProbeGroups(devs);
        else html += _resEmpty('No probing devices detected yet.', 'ok');

        return html;
      }

      let savedDevicesLoaded = false;
      let savedDevicesOpen = false;
      let savedDevicesShown = 0;
      function savedDevicesMore() {
        const list = document.getElementById('savedDevicesList');
        if (!list) return;
        const more = document.getElementById('savedDevicesMoreBtn');
        if (more) more.remove();
        if (!savedDevicesShown) list.innerHTML = '<div class="res-note">Loading...</div>';
        fetch('/api/probedb/view?off=' + savedDevicesShown + '&lim=50&sort=9&asc=0').then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }).then(d => {
          if (d.error) throw new Error(d.error);
          savedDevicesLoaded = true;
          if (!savedDevicesShown) list.innerHTML = '';
          if (!d.total) {
            list.innerHTML = '<div class="res-note">No saved devices</div>';
            return;
          }
          let h = '';
          for (const dv of d.rows) {
            let tags = '';
            if (dv.ssids && dv.ssids.length > 0) {
              tags += '<div class="res-tags"><span class="res-tags-lab">Probed</span>';
              for (const s of dv.ssids) tags += '<span class="res-tag" data-ssid="' + esc(s) + '">' + esc(s) + '</span>';
              tags += '</div>';
            }
            h += resItem({ mac: dv.mac, name: dv.name, rssi: dv.rssi, after: tags,
              chips: (dv.vendor && !isRandomMac(dv.mac) ? resChip(esc(dv.vendor)) : '') + resChip('seen ' + dv.seen + 'x') + resChip(dv.sessions + ' session' + (String(dv.sessions) === '1' ? '' : 's')) });
          }
          savedDevicesShown += d.rows.length;
          if (savedDevicesShown < d.total) h += '<button type="button" class="btn" id="savedDevicesMoreBtn" onclick="savedDevicesMore()">Show more (' + savedDevicesShown + ' of ' + d.total + ')</button>';
          list.insertAdjacentHTML('beforeend', h);
          if (typeof privacyMode !== 'undefined' && privacyMode) applyPrivacyToElement(list);
        }).catch((e) => {
          console.error('probedb load failed', e);
          list.innerHTML = '<div class="res-note danger">Failed to load (' + (e && e.message ? e.message : 'error') + ')</div>';
        });
      }
      function toggleSavedDevices() {
        const list = document.getElementById('savedDevicesList');
        const arrow = document.getElementById('savedDevicesArrow');
        if (!list || !arrow) return;
        savedDevicesOpen = !savedDevicesOpen;
        list.style.display = savedDevicesOpen ? 'block' : 'none';
        arrow.style.transform = savedDevicesOpen ? 'rotate(90deg)' : '';
        if (savedDevicesOpen && !savedDevicesLoaded) {
          savedDevicesShown = 0;
          savedDevicesMore();
        }
      }

      async function clearSavedDevices() {
        if (!await ahConfirm('Clear all saved probe devices?')) return;
        fetch('/api/probedb/clear', { method: 'POST' }).then(r => {
          if (!r.ok) throw new Error('HTTP ' + r.status);
          savedDevicesLoaded = false;
          savedDevicesOpen = false;
          const list = document.getElementById('savedDevicesList');
          const arrow = document.getElementById('savedDevicesArrow');
          if (list) { list.style.display = 'none'; list.innerHTML = ''; }
          if (arrow) arrow.style.transform = '';
          if (typeof toast === 'function') toast('Saved devices cleared');
        }).catch(e => { if (typeof toast === 'function') toast('Clear failed: ' + e.message, 'warning'); });
      }

      const DEV_CLASSES = [
        ['Phone', 185,/^(Phone|iPhone|AirDrop|Handoff|Nearby|Hey-Siri|Tethering|WiFi-Settings|ExposureNotif|Samsung$|Google|FastPair|Continuum|CDP-(iPhone|iPad|Android|WinPhone))/],
        ['Tag', 45, /^(Tag|FindMy|SmartTag|Tile|Keyring)/],
        ['Audio', 305, /^(Audio|AirPods|Samsung-Buds|MediaPlayer)/],
        ['Wearable', 265, /^(Wearable|Watch|HeartRate|Cycling)/],
        ['Vehicle', 0, /^(Vehicle|Auto$)/],
        ['Drone', 330, /^Drone/],
        ['Camera', 25, /^Camera/],
        ['Radio', 12, /^Radio/],
        ['Glasses', 285, /^(Glasses|EyeGlasses)/],
        ['Health', -1,/^(Health|BP$)/],
        ['Lock', 60, /^Lock/],
        ['Home', -1,/^(Home|HomeKit|Apple-TV|AirPlay|AirPrint|Display|Clock|Sensor|Environment|Robotic|Toy)/],
        ['Computer', -1,/^(Computer|Microsoft|MS-|SwiftPair|CDP)/],
        ['Input', -1,/^(Input|HID|Remote|Logitech|Barcode)/],
        ['Beacon', -1,/^(Beacon|iBeacon|Eddystone)/],
      ];

      function devClassOf(label) {
        for (const c of DEV_CLASSES) if (c[2].test(label)) return { name: c[0], hue: c[1] };
        return null;
      }

      function classBadge(line) {
        const cm = line.match(/\sC=(\S+)/);
        if (!cm) return '';
        const dc = devClassOf(cm[1]);
        const cls = esc(cm[1]);
        if (!dc) return '<span class="res-badge" title="Advertises ' + cls + '">' + cls + '</span>';
        return '<span class="res-badge cls" style="' + hueStyle(dc.hue) + '" title="' + dc.name + ': advertises ' + cls + '">' + cls + '</span>';
      }

      function deviceClassTable(lines) {
        const groups = {};
        lines.forEach(line => {
          const t = line.match(/^(WiFi|BLE)\s+[A-F0-9:]+\s+RSSI=/);
          if (!t) return;
          const cm = line.match(/\sC=(\S+)/);
          const dc = cm ? devClassOf(cm[1]) : null;
          const key = dc ? dc.name : (t[1] === 'WiFi' ? 'Wi-Fi' : 'Unclassified BLE');
          const r = line.match(/(?:Avg|RSSI)[:=]([-\d]+)dBm/);
          const g = groups[key] || (groups[key] = { hue: dc ? dc.hue : CHIP_HUE[t[1]], n: 0, best: -127 });
          g.n++;
          if (r && +r[1] > g.best) g.best = +r[1];
        });
        const keys = Object.keys(groups).sort((a, b) => groups[b].n - groups[a].n);
        if (!keys.length) return '';
        let h = '<div style="overflow-x:auto"><table class="res-tbl"><tr><th>Class</th><th>Devices</th><th>Strongest</th></tr>';
        keys.forEach(k => {
          const g = groups[k];
          const dot = '<span class="cls-dot" style="' + hueStyle(g.hue) + '"></span>';
          h += '<tr><td>' + dot + k + '</td><td>' + g.n + '</td><td style="color:' + rssiColorFor(g.best) + '">' + g.best + ' dBm</td></tr>';
        });
        return h + '</table></div>';
      }

      function parseDeviceScanResults(text) {
        let html = '';

        const modeMatch = text.match(/Mode: ([^\s]+)/);
        const durationMatch = text.match(/Duration: ([^\n]+)/) || text.match(/Elapsed: ([^\n]+)/);
        const hitsMatch = text.match(/Target Hits: (\d+)/);
        const uniqueMatch = text.match(/Unique devices: (\d+)/);

        if (modeMatch || durationMatch || hitsMatch || uniqueMatch) {
          const isTargetScan = /^\s*(Target|List) scan\b/.test(text);
          html += '<div id="deviceScanHeader" class="res-hero">';
          html += '<div class="res-hero-top"><div class="res-hero-title">';
          html += isTargetScan
            ? '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/></svg>'
            : '<svg viewBox="0 0 24 24"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>';
          html += (isTargetScan ? 'Target Scan' : 'Device Discovery') + '</div>' + _resScanPill(text) + '</div>';
          const _dsN = [modeMatch, durationMatch, hitsMatch, uniqueMatch].filter(Boolean).length;
          html += '<div class="res-stats" data-n="' + _dsN + '">';
          if (modeMatch) html += _resStat('Mode', esc(modeMatch[1]));
          if (durationMatch) html += _resStat('Duration', esc(durationMatch[1]));
          if (hitsMatch) html += _resStat('Target Hits', hitsMatch[1], parseInt(hitsMatch[1]) > 0 ? 'ok' : '');
          if (uniqueMatch) html += _resStat('Unique Devices', uniqueMatch[1]);
          html += '</div></div>';
        }

        const lines = text.split('\n');
        const probeAt = lines.findIndex(l => l.startsWith('--- Probe Intelligence'));
        html += deviceClassTable(probeAt >= 0 ? lines.slice(0, probeAt) : lines);
        let inProbeSection = false;
        let probeLines = [];
        let targetHtml = '';
        let normalHtml = '';

        lines.forEach(line => {
          if (line.startsWith('--- Probe Intelligence')) { inProbeSection = true; return; }
          if (inProbeSection) { if (line.trim().length > 0) probeLines.push(line.trim()); return; }

          const match = line.match(/^(WiFi|BLE)\s+([A-F0-9:]+)\s+RSSI=([-\d]+)dBm(?:\s+~([\d.]+)m\+\/-([\d.]+))?(?:\s+CH=(\d+))?(?:\s+"([^"]*)")?/);
          if (!match) return;

          const type = match[1];
          const mac = match[2];
          const rssi = match[3];
          const range = match[4] || '';
          const rangeSig = match[5] || '';
          const channel = match[6] || '';
          const name = match[7] || '';
          const isApple = / APPLE(?:\s|$)/.test(line);
          const vendMatch = line.match(/\sV=([^"\n]+)$/);

          const idBadge = classBadge(line);
          let chips = authChip(line) + idBadge;
          if (isApple && !idBadge) chips += resChip('APPLE', undefined, 'Apple device (advertises Apple 0x004C continuity)');
          if (range) chips += resChip('~' + range + ' m &plusmn;' + rangeSig, undefined, 'Estimated range from RSSI path-loss model (1-sigma)');
          const vendName = vendMatch ? vendMatch[1].trim() : '';
          if (vendName && !(isApple && /^apple/i.test(vendName)) && !idBadge.toLowerCase().includes('>' + vendName.toLowerCase())) chips += resChip(esc(vendName));
          const trendMatch = trendShown() && line.match(/\sTREND=([A-Z]+)(?:\(([-+\d.]+)\))?/);
          if (trendMatch && (trendMatch[1] === 'CLOSING' || trendMatch[1] === 'OPENING')) {
            const closer = trendMatch[1] === 'CLOSING';
            chips += resChip(closer ? 'Getting closer' : 'Moving away', closer ? 25 : 200, 'Signal ' + (closer ? 'rising' : 'falling') + ' ' + trendMatch[2] + ' dB over the last minute');
          } else if (trendMatch && trendMatch[1] === 'STEADY') {
            chips += resChip('Steady', undefined, 'Signal change ' + trendMatch[2] + ' dB over the last minute');
          } else if (trendMatch && trendMatch[1] === 'WAIT') {
            chips += resChip('Measuring', undefined, 'Needs 6 hits over 15 s before movement is known');
          }
          const isTarget = / TARGET(?:\s|$)/.test(line.replace(/"[^"]*"/g, '""'));
          const fd = window._fleetDevs && window._fleetDevs.get(mac);
          if (fd) { fd.used = true; chips += fleetSeenChips(fd, rssi, range); }
          const card = resItem({ mac, name, type, channel, rssi, target: isTarget, chips, rand: type === 'BLE' ?/ RAND(?:\s|$)/.test(line.replace(/"[^"]*"/g, '""')) : undefined });

          if (isTarget) targetHtml += card; else normalHtml += card;
        });

        html += targetHtml + normalHtml;

        if (probeLines.length > 0) {
          const pdevs = [];
          for (const pl of probeLines) { const d = parseProbeLine(pl); if (d) pdevs.push(d); }
          if (pdevs.length > 0) {
            html += '<div class="res-hero-title" style="margin:18px 0 12px;">Probe Intelligence &mdash; Grouped by Network (' + pdevs.length + ' Probing Device' + (pdevs.length === 1 ? '' : 's') + ')</div>';
            html += renderProbeGroups(pdevs);
          }
        }

        return html;
      }

      async function resetRandomizationDetection() {
        if (!await ahConfirm('Delete all linked identities, including the saved ones that load when a scan starts?')) return;
        
        fetch('/randomization/reset', { method: 'POST' })
          .then(r => r.text().then(data => {
            toast(data, r.ok ? 'success' : 'error');
            if (r.ok) resultsPoll(true);
          }))
          .catch(err => toast('Error: ' + err, 'error'));
      }

      function ahConfirm(msg) {
        const d = document.getElementById('ahDlg');
        if (!d || typeof d.showModal !== 'function') return Promise.resolve(window.confirm(msg));
        document.getElementById('ahDlgMsg').textContent = msg;
        const yes = document.getElementById('ahDlgYes'), no = document.getElementById('ahDlgNo');
        return new Promise(function(resolve) {
          function done(v) { yes.onclick = no.onclick = d.oncancel = null; if (d.open) d.close(); resolve(v); }
          yes.onclick = function() { done(true); };
          no.onclick = function() { done(false); };
          d.oncancel = function(e) { e.preventDefault(); done(false); };
          d.showModal();
          no.focus();
        });
      }

      function toast(msg, type = 'info') {
        const wrap = document.getElementById('toast');
        const el = document.createElement('div');
        el.className = `toast toast-${type}`;
        const typeLabels = {
          'success': 'SUCCESS',
          'error': 'ERROR',
          'warning': 'WARNING',
          'info': 'INFO'
        };
        el.innerHTML = `<div class="toast-content"><div class="toast-title">[${typeLabels[type] || typeLabels.info}]</div><div class="toast-message">${htmlEsc(msg)}</div></div>`;
        wrap.appendChild(el);
        requestAnimationFrame(() => el.classList.add('show'));
        const duration = type === 'success' ? 10000 : (type === 'error' ? 8000 : 4000);
        setTimeout(() => {
          el.classList.remove('show');
          setTimeout(() => wrap.removeChild(el), 300);
        }, duration);
      }
      
      function updateAutoEraseStatus() {
        fetch('/config/autoerase').then(response => response.json()).then(data => {
          const statusDiv = document.getElementById('autoEraseStatus');
          let statusText = '';
          let statusClass = '';

          const checkbox = document.getElementById('autoEraseEnabled');
          if (checkbox) {
            checkbox.checked = data.enabled;
          }
          if (typeof data.setupDelay !== 'undefined') _setChipVal('setupDelay', data.setupDelay);
          if (typeof data.delay !== 'undefined') _setChipVal('autoEraseDelay', data.delay);
          if (typeof data.cooldown !== 'undefined') _setChipVal('autoEraseCooldown', data.cooldown);
          if (typeof data.vibrationsRequired !== 'undefined') _setChipVal('vibrationsRequired', data.vibrationsRequired);
          if (typeof data.detectionWindow !== 'undefined') _setChipVal('detectionWindow', data.detectionWindow);

          if (!data.enabled) {
            statusText = 'Off. Manual erase only.';
            statusClass = 'status-disabled';
          } else if (data.inSetupMode) {
            const elapsed = data.currentTime - data.setupStartTime;
            const remaining = Math.max(0, Math.floor((data.setupDelay - elapsed) / 1000));
            statusText = `Arming in ${remaining} s.`;
            statusClass = 'status-setup';
          } else if (data.tamperActive) {
            statusText = 'Tampering detected. Erasing.';
            statusClass = 'status-danger';
          } else {
            statusText = 'Armed. Watching for tampering.';
            statusClass = 'status-active';
          }
          statusDiv.textContent = statusText;
          statusDiv.className = statusClass;
        }).catch(error => {
          document.getElementById('autoEraseStatus').textContent = 'Status unavailable';
        });
      }
      
      async function cancelErase() {
        const response = await fetch('/erase/cancel', {
          method: 'POST',
          headers: {'Content-Type': 'application/x-www-form-urlencoded'},
          body: 'confirm=' + encodeURIComponent(document.getElementById('eraseConfirm').value)
        });
        const data = await response.text();
        document.getElementById('eraseStatus').innerHTML = '<pre>' + data + '</pre>';
      }
      
      function pollEraseStatus() {
        const poll = setInterval(() => {
          fetch('/erase/status').then(response => response.text()).then(status => {
            document.getElementById('eraseStatus').innerHTML = '<pre>Status: ' + status + '</pre>';
            if (status === 'COMPLETED') {
              clearInterval(poll);
              // Show persistent success message
              document.getElementById('eraseStatus').innerHTML = '<pre style="color:var(--c-ok);font-weight:bold;">SUCCESS: Secure erase completed successfully</pre>';
              toast('All data erased.', 'success');
              // Clear the form
              document.getElementById('eraseConfirm').value = '';
            } else if (status.startsWith('FAILED')) {
              clearInterval(poll);
              document.getElementById('eraseStatus').innerHTML = '<pre style="color:var(--c-err);font-weight:bold;">FAILED: ' + status + '</pre>';
              toast('Secure erase failed: ' + status, 'error');
            }
          }).catch(error => {
            clearInterval(poll);
            toast('Status check failed: ' + error, 'error');
          });
        }, 1000); // Check every second for faster feedback
      }
      
      let _erasePskSet = false;
      function refreshPskStatus() {
        fetch('/erase/psk-status').then(r => r.json()).then(d => {
          _erasePskSet = !!d.pskSet;
          const badge = document.getElementById('erasePskBadge');
          const genRow = document.getElementById('eraseGenRow');
          const genKey = document.getElementById('eraseGenKey');
          const cur = document.getElementById('erasePskCur');
          if (badge) {
            badge.textContent = d.generated ? 'GENERATED KEY' : (_erasePskSet ? 'KEY SET BY YOU' : 'NO KEY');
            badge.className = 'psk-badge ' + (d.generated ? 'unset' : 'set');
          }
          if (genRow) genRow.style.display = d.generated ? '' : 'none';
          if (genKey) genKey.textContent = d.generated ? (d.key || '') : '';
          if (cur && d.generated && !cur.value) cur.value = d.key || '';
        }).catch(()=>{});
      }
      function pollSecureState() {
        fetch('/secure/status').then(r => r.text()).then(s => {
          const badge = document.getElementById('eraseStateBadge');
          const abort = document.getElementById('eraseAbortBtn');
          if (!badge || !abort) return;
          if (s && s.startsWith('TAMPER_ACTIVE')) {
            const sec = (s.split(':')[1] || '').replace('s','');
            badge.style.display = 'inline-flex';
            badge.textContent = 'TAMPER: ' + sec + 's to wipe';
            abort.style.display = 'block';
          } else {
            badge.style.display = 'none';
            abort.style.display = 'none';
          }
        }).catch(()=>{});
      }
      setInterval(() => { if (pageActive('system')) pollSecureState(); }, 5000);

      const _factoryResetTiers = {
        full: {btn: 'Wipe everything', hint: 'Erases all SD data and all settings. The node reboots.', warn: 'Erase all SD data and all settings? The node reboots. This cannot be undone.'},
        config: {btn: 'Reset settings', hint: 'Resets all settings, including the erase key. Keeps captured data. The node reboots.', warn: 'Reset all settings? Captured data is kept. The node reboots.'},
        data: {btn: 'Erase data', hint: 'Erases all captured data on the SD card. Keeps settings. The node reboots.', warn: 'Erase all captured data? Settings are kept. The node reboots.'}
      };
      function updateFactoryResetTier() {
        const tier = document.getElementById('factoryResetTier').value;
        const t = _factoryResetTiers[tier] || _factoryResetTiers.full;
        const btn = document.getElementById('factoryWipeBtn');
        const hint = document.getElementById('factoryResetScopeHint');
        if (btn) btn.textContent = t.btn;
        if (hint) hint.textContent = t.hint;
      }
      async function requestFactoryWipe() {
        const tier = document.getElementById('factoryResetTier').value;
        const t = _factoryResetTiers[tier] || _factoryResetTiers.full;
        const code = document.getElementById('factoryWipeConfirm').value;
        if (!code) {
          toast('Enter the erase key.', 'error');
          return;
        }
        if (!await ahConfirm(t.warn)) {
          return;
        }
        toast(t.btn + ' started...', 'warning');
        fetch('/factory-wipe', {
          method: 'POST',
          headers: {'Content-Type': 'application/x-www-form-urlencoded'},
          body: 'confirm=' + encodeURIComponent(code) + '&tier=' + encodeURIComponent(tier)
        }).then(response => response.text()).then(data => {
          const el = document.getElementById('factoryWipeStatus');
          el.style.display = 'block';
          el.innerHTML = '<pre>' + data + '</pre>';
          toast('Reset complete. Rebooting.', 'success');
        }).catch(error => {
          toast('Reset error: ' + error, 'error');
        });
      }

      function changeErasePsk() {
        const cur = document.getElementById('erasePskCur');
        const nk = document.getElementById('eraseNewPsk');
        const body = 'confirm=' + encodeURIComponent(cur ? cur.value : '') +
                     '&key=' + encodeURIComponent(nk.value);
        fetch('/erase/psk', {
          method: 'POST',
          headers: {'Content-Type': 'application/x-www-form-urlencoded'},
          body: body
        }).then(r => r.text().then(t => {
          toast(t, r.ok ? 'success' : 'error');
          if (r.ok) { nk.value = ''; if (cur) cur.value = ''; }
          refreshPskStatus();
        }))
          .catch(e => toast('Key change failed: ' + e, 'error'));
      }

      async function requestErase() {
        const confirm = document.getElementById('eraseConfirm').value;
        if (!confirm) {
          toast('Enter the erase key.', 'error');
          return;
        }
        if (!await ahConfirm('Last check: erase all data permanently?')) {
          return;
        }
        toast('Starting erase.', 'warning');
        fetch('/erase/request', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          body: `confirm=${encodeURIComponent(confirm)}`
        }).then(response => response.text()).then(data => {
          document.getElementById('eraseStatus').style.display = 'block';
          document.getElementById('eraseStatus').innerHTML = '<pre>' + data + '</pre>';
          toast('Erase started.', 'info');
          // Start polling for status
          pollEraseStatus();
        }).catch(error => {
          toast('Network error: ' + error, 'error');
        });
      }

      function formatDiagGrid(text,type){
        if(!text||text.trim()==='')return'<div class="data-empty">No data yet.</div>';
        let html='<div class="diag-grid">';
        const lines=text.trim().split('\n');
        lines.forEach(line=>{
          const parts=line.split(':');
          if(parts.length<2)return;
          const label=parts[0].trim();
          const value=parts.slice(1).join(':').trim();
          html+='<div class="stat-item">';
          html+='<div class="stat-label">'+label+'</div>';
          html+='<div class="stat-value" style="font-size:14px;">'+value+'</div>';
          html+='</div>';
        });
        html+='</div>';
        return html;
      }

      let tickStart = 0;
      async function tick() {
        if (tickRunning) {
          if (Date.now() - tickStart > 15000) tickRunning = false;
          else return;
        }
        tickRunning = true;
        tickStart = Date.now();
        try {
          refreshIdentityMap(false);
          const diagResponse = await fetch('/diag').catch(() => null);
          if (!diagResponse || !diagResponse.ok) {
            diagFailStreak++;
            if (diagFailStreak >= 2 && nodeReachable) {
              nodeReachable = false;
              setScanStatus('Node unreachable', 'offline');
              ['hardwareDiag', 'networkDiag'].forEach(function(id) {
                const el = document.getElementById(id);
                if (el && el.textContent === 'Loading...') el.innerHTML = '<div class="data-empty">Node not responding. Retrying.</div>';
              });
            }
            return;
          }
          if (!nodeReachable) {
            nodeReachable = true;
            resultsSynced = false;
            if (!loadEverSucceeded) load();
          }
          diagFailStreak = 0;
          const diagText = await diagResponse.text();
          const isScanning = diagText.includes('Scanning: yes');
          const isTriActive = diagText.includes('Triangulating: yes');
          radioBusy = isScanning || isTriActive;
          const taskMatch = diagText.match(/Task Type: ([^\n]+)/);
          radioBusyTask = taskMatch ? taskMatch[1].trim() : '';
          if (isScanning) stopResultsRefresh = 4;
          const sections = diagText.split('\n');
          meshEnabled = diagText.includes('Mesh: Enabled');
          updateMeshUI();
          const hbMatch = diagText.match(/Heartbeat: \w+ (\d+)min/);
          hbEnabled = diagText.includes('Heartbeat: Enabled');
          if (hbMatch) { const inp = document.getElementById('hbIntervalInput'); if (inp && document.activeElement !== inp) inp.value = hbMatch[1]; }
          updateHbUI();
          meshcoreOn = diagText.includes('Mesh transport: MeshCore');
          updateMeshcoreUI();
          vibrationEnabled = diagText.includes('Vibration Broadcasts: Enabled');
          updateVibrationUI();

          // --- System page updates: immediately after /diag, no extra fetches ---
          let hardware = '';
          let network = '';
          sections.forEach(line => {
            if (line.startsWith('SD Card records:')) {
              const m = line.match(/(\d+) not saved/);
              const ns = m ? parseInt(m[1], 10) : 0;
              if (ns > (window.__sdNotSaved || 0)) toast(`${ns} records could not be saved to the SD card. Check that a card is inserted and has free space.`, 'warning');
              window.__sdNotSaved = ns;
            }
            if (line.includes('WiFi Frames')) {
              const match = line.match(/(\d+)/);
              if (match) { document.getElementById('wifiFrames').innerText = match[1]; pushSpark('wifiFrames', parseInt(match[1], 10)); }
            }
            if (line.includes('BLE Frames')) {
              const match = line.match(/(\d+)/);
              if (match) { document.getElementById('bleFrames').innerText = match[1]; pushSpark('bleFrames', parseInt(match[1], 10)); }
            }
            if (line.includes('Devices Found')) {
              const match = line.match(/(\d+)/);
              if (match) document.getElementById('totalHits').innerText = match[1];
            }
            if (line.includes('Unique devices') && radioBusyTask !== 'baseline') {
              const match = line.match(/(\d+)/);
              if (match) { document.getElementById('uniqueDevices').innerText = match[1]; pushSpark('uniqueDevices', parseInt(match[1], 10)); }
            }
            if (line.includes('ESP32 Temp')) {
              const match = line.match(/([\d.]+)C/);
              if (match) { document.getElementById('temperature').innerHTML = match[1] + '<small>°C</small>'; pushSpark('temperature', parseFloat(match[1])); }
            }
            if (line.startsWith('Last reset:') || line.startsWith('Prev uptime:') ||
                line.startsWith('Results restored:') || line.startsWith('Free int heap:') ||
                line.startsWith('Min free int heap:') || line.startsWith('Scan stack free:')) {
              hardware += line + '\n';
            } else if (line.includes('SD Card') || line.includes('GPS') || line.includes('RTC') || line.includes('Vibration')) {
              hardware += line + '\n';
            } else if (line.includes('AP IP') || line.includes('Mesh') || line.includes('WiFi Channels')) {
              network += line + '\n';
            }
          });
          setHtml(document.getElementById('hardwareDiag'), formatDiagGrid(hardware, 'hardware'));
          setHtml(document.getElementById('networkDiag'), formatDiagGrid(network, 'network'));
          privacyApply(document.getElementById('hardwareDiag'));
          privacyApply(document.getElementById('networkDiag'));
          window.__lastDiag = Date.now();
          const uptimeMatch = diagText.match(/Up:(\d+):(\d+):(\d+)/);
          if (uptimeMatch) {
            document.getElementById('uptime').innerText = uptimeMatch[1] + ':' + uptimeMatch[2] + ':' + uptimeMatch[3];
          }
          const buildMatch = diagText.match(/^Build: (\S+)/m);
          if (buildMatch) {
            if (window.__build && window.__build !== buildMatch[1]) { location.reload(); return; }
            window.__build = buildMatch[1];
          }
          const boardMatch = diagText.match(/^Board: (\w+)/m);
          if (boardMatch) {
            if (window.__board && window.__board !== boardMatch[1]) { location.reload(); return; }
            window.__board = boardMatch[1];
          }
          updateStatusIndicators(diagText);
          updateMeshTxIndicator(diagText);

          if (radioBusyTask === 'baseline' && !baselineUpdateInterval) updateBaselineStatus();
          syncStopAllBtn();
          lastScanningState = isScanning;
        } catch (e) {
          console.error('Tick error:', e);
        } finally {
          tickRunning = false;
        }
      }

      // === Incidents panel ===
      function fmtIncUptime(ms){
        const s = Math.floor(ms/1000), h=Math.floor(s/3600), m=Math.floor((s%3600)/60), ss=s%60;
        if (h>0) return h+':'+String(m).padStart(2,'0')+':'+String(ss).padStart(2,'0');
        return String(m).padStart(2,'0')+':'+String(ss).padStart(2,'0');
      }
      function esc(s){ return String(s||'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
      function _atkColor(t){
        t=(t||'').toUpperCase();
        if(t.startsWith('DEAUTH'))return '#ef4444';
        if(t.startsWith('EVILTWIN'))return '#f97316';
        if(t.startsWith('KARMA'))return '#ec4899';
        if(t.startsWith('PMKID'))return '#14b8a6';
        if(t.startsWith('SAE'))return '#eab308';
        if(t.startsWith('BEACON'))return '#f59e0b';
        if(t.startsWith('AUTH_FLOOD'))return '#fb7185';
        if(t.startsWith('ASSOC'))return '#a855f7';
        if(t.startsWith('PROBE')||t==='RECON')return '#38bdf8';
        if(t.startsWith('HSHK')||t.startsWith('KRACK'))return '#84cc16';
        if(t.startsWith('OWE'))return '#22d3ee';
        if(t.startsWith('FRAG'))return '#c084fc';
        if(t.startsWith('TSF'))return '#2dd4bf';
        if(t.startsWith('JAM'))return '#f43f5e';
        if(t.startsWith('RADIO_DETECTED'))return '#38bdf8';
        if(t.startsWith('MESH'))return '#818cf8';
        if(t.startsWith('PWNA'))return '#fbbf24';
        if(t.startsWith('ATTACKER'))return '#fb923c';
        if(t.startsWith('SSID'))return '#fcd34d';
        if(t.startsWith('BLE'))return '#94a3b8';
        return '#9ca3af';
      }
      function _incWhen(e){
        if(e.epoch&&e.epoch>946684800)return nodeTime(e.epoch).substring(5);
        return fmtIncUptime(e.ts||0)+' up';
      }
      function _incDetail(e){
        let d=e.raw||'';
        if(e.type&&d.startsWith(e.type+':'))d=d.slice(e.type.length+1);
        if(e.src&&e.src!=='local'&&d.startsWith(e.src))d=d.slice(e.src.length).replace(/^:/,'');
        return d;
      }
      let _incLastHtml = null;
      async function loadIncidents(){
        try {
          const r = await fetch('/api/incidents.json?limit=200');
          if (!r.ok) return;
          const arr = await r.json();
          const ftype = document.getElementById('incFilter').value;
          const fsrc  = document.getElementById('incSrc').value;
          const body = document.getElementById('incBody');
          const sessMs = (_sessMark && _sessMark.marked) ? (_sessMark.ms||0) : 0;
          const filtered = arr.slice().reverse().filter(e =>
            (!ftype || e.type === ftype) &&
            (!fsrc  || (fsrc === 'local' ? e.src === 'local' : e.src !== 'local')) &&
            (!sessMs || (e.ts||0) >= sessMs)
          );
          document.getElementById('incCount').textContent = filtered.length + ' / ' + arr.length + ' total';
          let html;
          if (filtered.length === 0) {
            html = '<tr><td colspan="5" style="padding:12px;color:var(--mut);">No incidents</td></tr>';
          } else {
            html = '';
            for (const e of filtered) {
              html += '<tr>'
                    + '<td class="sa-when">'+ esc(_incWhen(e)) +'</td>'
                    + '<td><span class="sa-node">'+ esc(e.node) +'</span></td>'
                    + '<td class="sa-mac">'+ esc(e.src) +'</td>'
                    + '<td style="font-weight:600;color:'+_atkColor(e.type)+';">'+ esc(e.type) +'</td>'
                    + '<td class="sa-detail">'+ esc(_incDetail(e)) +'</td>'
                    + '</tr>';
            }
          }
          if (html !== _incLastHtml) {
            setHtml(body, html);
            privacyApply(body);
            _incLastHtml = html;
          }
          const latest = document.getElementById('incLatest');
          if (latest) {
            const top = arr.slice().reverse().slice(0, 3);
            setHtml(latest, top.length === 0
              ? '<tr><td colspan="4" style="padding:12px;color:var(--mut);">No incidents</td></tr>'
              : top.map(e => '<tr><td class="sa-when">' + esc(_incWhen(e)) + '</td>'
                  + '<td style="font-weight:600;color:' + _atkColor(e.type) + ';">' + esc(e.type) + '</td>'
                  + '<td class="sa-mac">' + esc(e.src) + '</td>'
                  + '<td><span class="sa-node">' + esc(e.node) + '</span></td></tr>').join(''));
            privacyApply(latest);
          }
          const incBadge = document.getElementById('snBadgeInc');
          if (incBadge) incBadge.textContent = arr.length ? String(arr.length) : '';
        } catch(e){ console.error('loadIncidents', e); }
      }
      function downloadIncidents(){ window.open('/api/incidents.jsonl', '_blank'); }
      async function clearIncidents(){
        if (!await ahConfirm('Clear all incidents from memory and SD?')) return;
        await fetch('/api/incidents', {method:'DELETE'});
        loadIncidents();
      }
      document.getElementById('incFilter').addEventListener('change', loadIncidents);
      document.getElementById('incSrc').addEventListener('change', loadIncidents);
      setInterval(() => { if (pageActive('detect')) loadIncidents(); }, 5000);
      loadIncidents();

      async function sentinelRefresh(){
        try {
          const r = await fetch('/api/sentinel/status',{cache:'no-store'});
          if (!r.ok) return;
          const j = await r.json();
          let txt='DISABLED', col='var(--mut)';
          if (j.scanning){txt='KILLED (scan active)';col='var(--warn)';}
          else if (j.running){txt='RUNNING';col='var(--c-wifi)';}
          else if (j.enabled){txt='enabled, task not running';col='var(--warn)';}
          const el2=document.getElementById('sentStatus2');
          if(el2){el2.textContent=txt;el2.style.color=col;}
          const dot=document.getElementById('snDot');
          if(dot)dot.style.background=j.running?'var(--acc)':col;
          const tb=document.getElementById('sentToggleBtn');
          if(tb){tb.textContent=j.enabled?'Stop Sentinel':'Start Sentinel';tb.className=j.enabled?'btn danger':'btn primary';}
        } catch(e){ console.error('sentinelRefresh', e); }
      }
      setInterval(() => { if (pageActive('detect')) sentinelRefresh(); }, 4000);
      sentinelRefresh();

      (function(){
        const tri = document.getElementById('triangulate');
        const opts = document.getElementById('triangulateOptions');
        if (tri) tri.checked = false;
        if (opts) opts.style.display = 'none';
      })();

      document.getElementById('triangulate').addEventListener('change', e => {
        document.getElementById('triangulateOptions').style.display = e.target.checked ? 'block' : 'none';
        const secsInput = document.querySelector('input[name="secs"]');
        if (e.target.checked) {
          const tgtInput = document.querySelector('#s input[name="targetMac"]');
          if (tgtInput && !tgtInput.value.trim()) {
            const first = firstTriangulatableTarget();
            if (first) {
              tgtInput.value = first;
              toast('Using target from the list: ' + first);
            }
          }
          if (parseInt(secsInput.value) < 20) {
            secsInput.value = 20;
            toast('Triangulation needs at least 20 seconds.');
          }
          secsInput.setAttribute('min', '20');
        } else {
          secsInput.setAttribute('min', '0');
        }
      });

      document.getElementById('f').addEventListener('submit', e => {
        e.preventDefault();
        ajaxForm(e.target, 'Targets saved ✓').then(ok => { if (ok) setTimeout(load, 500); });
      });
      document.getElementById('list').addEventListener('change', () => document.getElementById('f').requestSubmit());

      document.getElementById('af').addEventListener('submit', e => {
        e.preventDefault();
        ajaxForm(e.target, 'Allowlist saved ✓').then(ok => { if (ok) setTimeout(() => {
          fetch('/allowlist-export').then(r => r.text()).then(t => {
            document.getElementById('wlist').value = t;
            document.getElementById('allowlistCount').textContent = t.split('\n').filter(x => x.trim()).length + ' entries';
          });
        }, 500); });
      });

      document.getElementById('nodeForm').addEventListener('submit', function(e) {
        e.preventDefault();
        const input = document.getElementById('nodeId');
        const value = input.value.trim().toUpperCase();
        input.value = value;
        
        if (value === '') {
            toast('Node ID: 2 to 5 letters or digits.', 'error');
            return;
        }
        
        if (value.length < 2) {
            toast('Node ID: at least 2 characters.', 'error');
            return;
        }
        
        if (value.length > 5) {
            toast('Node ID: at most 5 characters.', 'error');
            return;
        }
        
        if (!/^[A-Z0-9]+$/.test(value)) {
            toast('Use letters and digits only.', 'error');
            return;
        }
        
        ajaxForm(e.target, 'Node ID updated');
        setTimeout(loadNodeId, 500);
      });

      document.getElementById('gpsManForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const lat = Number(document.getElementById('gpsManLat').value.trim());
        const lon = Number(document.getElementById('gpsManLon').value.trim());
        if (!document.getElementById('gpsManLat').value.trim() || !document.getElementById('gpsManLon').value.trim() ||
            !isFinite(lat) || !isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) {
          toast('Latitude -90 to 90, longitude -180 to 180.', 'error');
          return;
        }
        await ajaxForm(e.target);
        loadGpsManual();
      });

      async function prepScanStart(starterText) {
        stopPending = false;
        radioBusy = true;
        stopResultsRefresh = 8;
        resultsEpoch++;
        const el = document.getElementById('r');
        const paint = !!(el && !el.contains(document.activeElement));
        if (paint) lastResultsText = '';
        syncStopAllBtn();
        try {
          await fetch('/clear-results', { method: 'POST' });
        } catch (err) {
          console.warn('[SCAN] /clear-results failed (continuing — UI clears anyway):', err);
        }
        resultsEpoch++;
        if (paint) {
          el.innerHTML = parseAndStyleResults(starterText || 'Scan starting...\n');
          switchPage('results');
        }
      }

      function abortScanStart(msg) {
        radioBusy = false;
        radioBusyTask = '';
        stopPending = false;
        lastScanStartTime = 0;
        lastResultsText = '';
        stopResultsRefresh = 4;
        resetScanControls();
        setScanStatus('Idle', 'idle');
        syncStopAllBtn();
        const el = document.getElementById('r');
        if (el && !el.contains(document.activeElement)) el.innerHTML = parseAndStyleResults(msg || 'Scan did not start.\n');
        tick();
      }

      document.getElementById('s').addEventListener('submit', async e => {
          e.preventDefault();

          if (isRadioBusy()) return;

          const now = Date.now();
          const state = scanDebounce.listScan;

          // Prevent double-submission
          if (state.inProgress) {
              toast('A scan is already running.', 'warning');
              return;
          }

          // Enforce cooldown period
          if (now - state.lastSubmit < state.cooldown) {
              const remaining = Math.ceil((state.cooldown - (now - state.lastSubmit)) / 1000);
              toast(`Wait ${remaining}s before the next scan.`, 'warning');
              return;
          }

          const fd = new FormData(e.target);
          const submitBtn = e.target.querySelector('button[type="submit"]');

          // Check if triangulation mode is selected
          const isTriangulation = fd.has('triangulate') && fd.get('triangulate') === '1';

          if (isTriangulation) {
            const tgtInput = e.target.querySelector('input[name="targetMac"]');
            let tgt = String(fd.get('targetMac') || '').trim();
            if (!tgt) {
              tgt = firstTriangulatableTarget();
              if (tgt) {
                if (tgtInput) tgtInput.value = tgt;
                toast('No MAC entered. Using the first target: ' + tgt);
              }
            }
            if (!isTriangulateTarget(tgt)) {
              toast(tgt ? 'Invalid target: ' + tgt + '. Use AA:BB:CC:DD:EE:FF.'
                        : 'Enter a target MAC or add one to the target list.', 'error');
              if (tgtInput) tgtInput.focus();
              return;
            }
            fd.set('targetMac', tgt);
          } else if (!(document.getElementById('list')?.value || '').trim()) {
            toast('No targets. Add MACs or OUIs to the target list.', 'error');
            document.getElementById('list')?.focus();
            return;
          }

          // Mark as in progress
          state.inProgress = true;
          state.lastSubmit = now;

          lastScanStartTime = now;

          // Immediately update UI to show scanning state for ALL scan types
          setScanStatus(isTriangulation ? 'Triangulate' : 'Target Scan', 'active');

          // Update button immediately for all scan types
          if (submitBtn) {
              submitBtn.textContent = 'Stop Scan';
              submitBtn.classList.remove('primary');
              submitBtn.classList.add('danger');
              submitBtn.disabled = false;  // Keep enabled so they can stop
              submitBtn.style.opacity = '1';
              submitBtn.style.cursor = 'pointer';
              submitBtn.type = 'button';
              submitBtn.onclick = stopScan;
          }

          {
              const modeVal = parseInt(document.querySelector('#s select[name="mode"]')?.value ?? '2');
              const modeLabel = ['WiFi', 'BLE', 'WiFi+BLE'][modeVal] ?? 'WiFi+BLE';
              // known until the first hit - do not claim the selected scan mode here.
              const triOn = document.getElementById('triangulate')?.checked;
              await prepScanStart('Target scan starting...\nMode: ' + (triOn ? 'detecting' : modeLabel) + '\n');
          }

          fetch('/scan', {
            method: 'POST',
            body: fd
          }).then(r => {
            console.log('[SCAN] Response received at', new Date().toISOString());
            if (!r.ok) return r.text().then(t => {
              const msg = t && t.trim() ? t.trim() : ('Scan rejected (HTTP ' + r.status + ')');
              toast(msg, r.status === 409 ? 'warning' : 'error');
              abortScanStart(msg + '\n');
              return null;
            });
            return r.text();
          }).then(t => {
            if (t === null) return;
            console.log('[SCAN] Response text:', t, 'at', new Date().toISOString());
            toast(t);
            console.log('[SCAN] Forcing tick() at', new Date().toISOString());
            setTimeout(() => {
              console.log('[SCAN] tick() executing at', new Date().toISOString());
              tick();
            }, 100);
          }).catch(err => {
            console.error('[SCAN] Error at', new Date().toISOString(), err);
            toast('Error: ' + err.message, 'error');
            abortScanStart('Scan request failed: ' + err.message + '\n');
          }).finally(() => {
            setTimeout(() => {
              state.inProgress = false;
              // Don't reset button state - we updated it immediately on click
              // and tick() will sync it with the actual backend state
              console.log('[SCAN] State reset at', new Date().toISOString());
            }, 500);
          });
        });

      let pcapPollTimer = null;
      const PCAP_ICON_WIFI = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M5 12.5a10 10 0 0 1 14 0"/><path d="M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1.2" fill="currentColor" stroke="none"/></svg>';
      const PCAP_ICON_BLE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"><path d="M8 7.5 16 16.5 12 20V4l4 3.5L8 16.5"/></svg>';
      const PCAP_ICON_GET = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="M8 11l4 4 4-4"/><path d="M4 20h16"/></svg>';
      const PCAP_ICON_DEL = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16"/><path d="M9 7V5h6v2"/><path d="M6 7l1 13h10l1-13"/><path d="M10 11v6M14 11v6"/></svg>';
      const PCAP_ICON_REC = '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="5" fill="currentColor"/></svg>';
      const PCAP_MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
      function pcapStampLabel(name) {
        const m = name.match(/(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})/);
        if (!m) return name.replace(/^(wifi|ble)_/, '').replace(/^auto_/, '').replace(/\.pcap$/, '');
        return PCAP_MONTHS[+m[2] - 1] + ' ' + (+m[3]) + ', ' + m[4] + ':' + m[5];
      }
      function fmtBytes(n) {
        if (n < 1024) return n + ' B';
        if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
        return (n / 1048576).toFixed(1) + ' MB';
      }
      function applyPcapBandVisibility(dualBand) {
        const wrap = document.getElementById('pcapBandWrap');
        if (!wrap) return;
        const wifi = document.getElementById('pcapRadio').value === '0';
        wrap.style.display = (dualBand && wifi) ? '' : 'none';
      }
      function pcapToggleList(sfx) {
        sfx = sfx || '';
        document.getElementById('pcapFilesBody' + sfx).classList.toggle('collapsed');
        document.getElementById('pcapFilesIcon' + sfx).classList.toggle('open');
      }
      async function pcapDeleteOne(name) {
        if (!await ahConfirm('Delete ' + name + '?')) return;
        const fd = new FormData();
        fd.append('f', name);
        const r = await fetch('/pcap/delete', { method: 'POST', body: fd });
        toast(await r.text(), r.ok ? 'success' : 'error');
        refreshPcapList();
      }
      async function pcapDeleteAll() {
        const n = document.getElementById('pcapCount').textContent;
        if (n === '0') { toast('No captures to delete', 'warning'); return; }
        if (!await ahConfirm('Delete all ' + n + ' captures? This cannot be undone.')) return;
        const r = await fetch('/pcap/delete-all', { method: 'POST' });
        toast(await r.text(), r.ok ? 'success' : 'error');
        refreshPcapList();
      }
      let _pcapList = null;
      function refreshPcapList() {
        fetch('/pcap/list').then(r => r.json()).then(list => {
          _pcapList = list;
          pcapPaintList();
        }).catch(() => {});
      }
      function pcapPaintList() {
          const list = _pcapList;
          if (!list) return;
          const card = document.getElementById('pcapFilesResCard');
          if (card) card.style.display = list.length ? '' : 'none';
          const boxes = ['', 'Res'].map(s => document.getElementById('pcapFileList' + s)).filter(Boolean);
          ['', 'Res'].forEach(s => {
            const c = document.getElementById('pcapCount' + s);
            if (c) c.textContent = list.length;
          });
          if (!list.length) {
            boxes.forEach(b => { b.innerHTML = '<div class="pcap-empty">No captures on SD yet.</div>'; });
            return;
          }
          const pcapStamp = f => (f.name.match(/\d{8}_\d{6}/) || [''])[0];
          list.sort((a, b) => {
            const x = pcapStamp(a), y = pcapStamp(b);
            if (x !== y) return x < y ? 1 : -1;
            return a.name < b.name ? 1 : -1;
          });
          const rows = list.map(f => {
            const ble = f.name.indexOf('ble_') === 0;
            const auto = f.name.indexOf('_auto_') >= 0;
            const label = pcapStampLabel(f.name);
            return '<div class="pcap-row' + (f.active ? ' recording' : '') + '">' +
              '<span class="pcap-radio ' + (ble ? 'ble' : 'wifi') + '" title="' + (ble ? 'BLE' : 'Wi-Fi') + '">' +
                (ble ? PCAP_ICON_BLE : PCAP_ICON_WIFI) + '</span>' +
              '<div class="pcap-row-name" title="' + f.name + '"><span class="pcap-row-text">' + label + '</span>' +
                (auto ? '<span class="pcap-auto">auto</span>' : '') + '</div>' +
              '<div class="pcap-row-size">' + fmtBytes(f.size) + '</div>' +
              '<a class="pcap-act" href="/pcap/download?f=' + encodeURIComponent(f.name) + '" download data-ajax="false" title="Download" aria-label="Download">' + PCAP_ICON_GET + '</a>' +
              (f.active
                ? '<span class="pcap-act rec" title="Still recording" aria-label="Still recording">' + PCAP_ICON_REC + '</span>'
                : '<button type="button" class="pcap-act del" onclick="pcapDeleteOne(\'' + f.name + '\')" title="Delete" aria-label="Delete">' + PCAP_ICON_DEL + '</button>') +
            '</div>';
          }).join('');
          boxes.forEach(b => setHtml(b, rows));
      }
      function refreshPcapStatus() {
        if (pcapPollTimer) { clearTimeout(pcapPollTimer); pcapPollTimer = null; }
        fetch('/pcap/status').then(r => r.json()).then(d => {
          applyPcapBandVisibility(!!d.dualBand);
          refreshPcapList();
          if ((d.active || radioBusy) && document.getElementById('detectionMode').value === 'pcap') {
            pcapPollTimer = setTimeout(refreshPcapStatus, 2000);
          }
        }).catch(() => {});
      }
      document.getElementById('pcapRadio').addEventListener('change', function() {
        fetch('/pcap/status').then(r => r.json())
          .then(d => applyPcapBandVisibility(!!d.dualBand)).catch(() => {});
      });

      document.getElementById('detectionMode').addEventListener('change', function() {
        const selectedMethod = this.value;
        setDetectionDesc(selectedMethod);
        const standardControls = document.getElementById('standardDurationControls');
        const baselineControls = document.getElementById('baselineConfigControls');
        const randomizationModeControls = document.getElementById('randomizationModeControls');
        const deviceScanModeControls = document.getElementById('deviceScanModeControls');
        const probeScanModeControls = document.getElementById('probeScanModeControls');
        const droneScanModeControls = document.getElementById('droneScanModeControls');
        const csiControls = document.getElementById('csiControls');
        const pcapControls = document.getElementById('pcapControls');
        const pcapFiles = document.getElementById('pcapFiles');
        const startBtn = document.getElementById('startDetectionBtn');
        const resetBaselineBtn = document.getElementById('resetBaselineBtn');
        const clearOldBtn = document.getElementById('clearOldBtn');
        const resetRandBtn = document.getElementById('resetRandBtn');

        resetBaselineBtn.style.display = 'none';
        markBaselineUi(false);
        clearOldBtn.style.display = 'none';
        resetRandBtn.style.display = 'none';
        standardControls.style.display = 'none';
        baselineControls.style.display = 'none';
        randomizationModeControls.style.display = 'none';
        deviceScanModeControls.style.display = 'none';
        probeScanModeControls.style.display = 'none';
        droneScanModeControls.style.display = 'none';
        csiControls.style.display = 'none';
        if (!window.csiApplyPreset) {
          window.csiApplyPreset = function (p) {
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(            const presets = { low: [0.070, 8, 2], medium: [0.070, 8, 1], high: [0.056, 4, 1] };
)HTML"
#else
R"HTML(            const presets = { low: [0.140, 8, 2], medium: [0.140, 8, 1], high: [0.115, 4, 1] };
)HTML"
#endif
R"HTML(            const v = presets[p];
            if (!v) return;
            document.getElementById('csiThr').value = v[0];
            document.getElementById('csiDwell').value = v[1];
            document.getElementById('csiSpots').value = v[2];
          };
          ['csiThr', 'csiDwell', 'csiSpots'].forEach(function (id) {
            const el = document.getElementById(id);
            if (el) el.addEventListener('input', function () {
              document.getElementById('csiPreset').value = 'custom';
            });
          });
        }
        pcapControls.style.display = 'none';
        pcapFiles.style.display = 'none';
        startBtn.textContent = (selectedMethod === 'pcap') ? 'Start Capture' : 'Start Scan';
        document.getElementById('baselineStatus').style.display = 'none';

        if (selectedMethod === 'baseline') {
          baselineControls.style.display = 'block';
          resetBaselineBtn.style.display = 'inline-block';
          document.getElementById('detectionDuration').disabled = true;
          document.getElementById('baselineMonitorDuration').disabled = false;
          updateBaselineStatus();
          
        } else if (selectedMethod === 'randomization-detection') {
          standardControls.style.display = 'block';
          randomizationModeControls.style.display = 'block';
          clearOldBtn.style.display = 'inline-block';
          resetRandBtn.style.display = 'inline-block';
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;
          
        } else if (selectedMethod === 'device-scan') {
          standardControls.style.display = 'block';
          deviceScanModeControls.style.display = 'block';
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;
          
        } else if (selectedMethod === 'drone-detection') {
          standardControls.style.display = 'block';
          droneScanModeControls.style.display = 'block';
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;

        } else if (selectedMethod === 'probe-scan') {
          standardControls.style.display = 'block';
          probeScanModeControls.style.display = 'block';
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;

        } else if (selectedMethod === 'csi-motion') {
          standardControls.style.display = 'block';
          csiControls.style.display = 'block';
          csiApplyPreset(document.getElementById('csiPreset').value);
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;

        } else if (selectedMethod === 'pcap') {
          standardControls.style.display = 'block';
          pcapControls.style.display = 'block';
          pcapFiles.style.display = 'block';
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;
          refreshPcapStatus();

        } else {
          standardControls.style.display = 'block';
          document.getElementById('detectionDuration').disabled = false;
          document.getElementById('baselineMonitorDuration').disabled = true;
        }
        document.getElementById('forever3').disabled = document.getElementById('detectionDuration').disabled;
        const isPcap = selectedMethod === 'pcap';
        if (isPcap) document.getElementById('forever3').checked = false;
        document.getElementById('forever3').closest('.opt-list').style.display = isPcap ? 'none' : 'flex';
        document.getElementById('detectionDuration').min = isPcap ? 1 : 0;
        document.getElementById('foreverBaseline').disabled = document.getElementById('baselineMonitorDuration').disabled;
      });

      document.getElementById('sniffer').addEventListener('submit', async e => {
        e.preventDefault();

        if (isRadioBusy()) return;

        const now = Date.now();
        const state = scanDebounce.sniffer;

        if (state.inProgress) {
          toast('A scan is already running.', 'warning');
          return;
        }

        if (now - state.lastSubmit < state.cooldown) {
          const remaining = Math.ceil((state.cooldown - (now - state.lastSubmit)) / 1000);
          toast(`Wait ${remaining}s before the next scan.`, 'warning');
          return;
        }

        const fd = new FormData(e.target);
        const _wc = document.getElementById('wifiChannels');
        if (_wc && _wc.value.trim()) fd.append('ch', _wc.value.trim());
        const detectionMethod = fd.get('detection');
        const submitBtn = document.getElementById('startDetectionBtn');
        let endpoint = '/sniffer';

        state.inProgress = true;
        state.lastSubmit = now;
        lastScanStartTime = now;

        const detMethodLabels = {
          'device-scan': 'Device Discovery', 'drone-detection': 'Drone RID',
          'deauth': 'Deauth Detection', 'baseline': 'Baseline',
          'randomization-detection': 'MAC Tracer', 'probe-scan': 'Probe Scanner',
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(          'fpv-video': 'Analog FPV',
)HTML"
#endif
R"HTML(          'csi-motion': 'CSI Motion', 'pcap': 'Packet Capture'
        };
        setScanStatus(detMethodLabels[detectionMethod] || 'Scanning', 'active');

        if (submitBtn) {
            submitBtn.textContent = 'Stop ' + (detMethodLabels[detectionMethod] || 'Scan');
            submitBtn.classList.remove('primary');
            submitBtn.classList.add('danger');
            submitBtn.disabled = false;
            submitBtn.style.opacity = '1';
            submitBtn.style.cursor = 'pointer';
            submitBtn.type = 'button';
            submitBtn.onclick = stopScan;
        }

        if (detectionMethod === 'csi-motion') {
          toast('CSI starting - you may lose connection to the AP', 'warning');
        }
        if (detectionMethod === 'pcap') {
          setTimeout(refreshPcapStatus, 500);
        }
        if (detectionMethod === 'randomization-detection') {
          const randMode = document.getElementById('randomizationMode').value;
          fd.append('randomizationMode', randMode);
        }
        if (detectionMethod === 'drone-detection') {
          endpoint = '/drone';
          fd.delete('detection');
        }

        const resetState = () => {
          setTimeout(() => {
            state.inProgress = false;
          }, 500);
        };

        {
            const starterLabel = detMethodLabels[detectionMethod] || 'Scan';
            await prepScanStart(starterLabel + ' starting...\n');
        }

        if (detectionMethod === 'baseline') {
          setTimeout(updateBaselineStatus, 500);
          const rssiThreshold = document.getElementById('baselineRssiThreshold').value;
          const duration = document.getElementById('baselineDuration').value;
          const ramSize = document.getElementById('baselineRamSize').value;
          const absence = document.getElementById('absenceThreshold').value;
          const reappear = document.getElementById('reappearanceWindow').value;
          const rssiDelta = document.getElementById('rssiChangeDelta').value;
          const trilat = document.getElementById('baselineTrilat').checked ? '1' : '0';
          const trilatSecs = encodeURIComponent(document.getElementById('baselineTrilatSecs').value);

          fetch('/baseline/config', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: `rssiThreshold=${rssiThreshold}&baselineDuration=${duration}&ramCacheSize=${ramSize}&absenceThreshold=${absence}&reappearanceWindow=${reappear}&rssiChangeDelta=${rssiDelta}&trilat=${trilat}&trilatSecs=${trilatSecs}`
          }).then(() => {
            return fetch(endpoint, {
              method: 'POST',
              body: fd
            });
          }).then(r => {
            if (r.status === 409) return r.text().then(t => { toast(t, 'warning'); abortScanStart(t + '\n'); return null; });
            return r.text();
          }).then(t => {
            if (t === null) return;
            toast(t, 'success');
            setTimeout(() => { tick(); }, 100);
            updateBaselineStatus();
          }).catch(err => {
            toast('Error: ' + err, 'error');
            abortScanStart('Scan request failed: ' + err + '\n');
          }).finally(resetState);
        } else {
          fetch(endpoint, {
            method: 'POST',
            body: fd
          }).then(r => {
            if (r.status === 409) return r.text().then(t => { toast(t, 'warning'); abortScanStart(t + '\n'); return null; });
            return r.text();
          }).then(t => {
            if (t === null) return;
            toast(t, 'success');
            setTimeout(() => { tick(); }, 100);
          }).catch(err => {
            toast('Error: ' + err, 'error');
            abortScanStart('Scan request failed: ' + err + '\n');
          }).finally(resetState);
        }
      });

      const TILE_ICONS = {
        'target': '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
        'device-scan': '<rect x="3" y="4" width="13" height="10" rx="1.5"/><rect x="15" y="9" width="6" height="11" rx="1.5"/><path d="M6 18h6"/>',
        'probe-scan': '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/><path d="M8.5 11a2.5 2.5 0 0 1 5 0"/>',
        'randomization-detection': '<path d="M16 3h5v5"/><path d="M4 20L21 3"/><path d="M21 16v5h-5"/><path d="M15 15l6 6"/><path d="M4 4l5 5"/>',
        'drone-detection': '<circle cx="5" cy="5" r="2.5"/><circle cx="19" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M7 7l2 2M17 7l-2 2M7 17l2-2M17 17l-2-2"/>',
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        'fpv-video': '<path d="M12 20v-7"/><circle cx="12" cy="11" r="2"/><path d="M7.8 15.2a6 6 0 0 1 0-8.4M16.2 6.8a6 6 0 0 1 0 8.4"/><path d="M4.9 18a10 10 0 0 1 0-14M19.1 4a10 10 0 0 1 0 14"/>',
)HTML"
#endif
R"HTML(        'baseline': '<path d="M3 3v18h18"/><path d="M7 14l4-4 3 3 5-6"/>',
        'deauth': '<path d="M12 2l9 4v6c0 5-4 9-9 10-5-1-9-5-9-10V6z"/><path d="M12 8v5"/><circle cx="12" cy="16.5" r=".6"/>',
        'csi-motion': '<path d="M2 12h3l2-6 4 12 3-9 2 3h6"/>',
        'pcap': '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>'
      };
      let scanPick = document.getElementById('detectionMode').value;
      const SCAN_ITEMS = [{ v: 'target', n: 'Target Scan', g: 'recon' }].concat(
        [...document.getElementById('detectionMode').options].map(o => ({ v: o.value, n: o.textContent, g: (o.parentElement.label || '').toLowerCase() })));
      function selectScan(v) {
        scanPick = v;
        const tgt = v === 'target';
        document.getElementById('paneTarget').style.display = tgt ? '' : 'none';
        document.getElementById('paneRecon').style.display = tgt ? 'none' : '';
        if (!tgt) {
          const dm = document.getElementById('detectionMode');
          if (dm.value !== v) { dm.value = v; dm.dispatchEvent(new Event('change')); }
        }
        document.getElementById('scanTitle').textContent = (SCAN_ITEMS.find(i => i.v === v) || {}).n || '';
        setDetectionDesc(v);
        const cls = document.getElementById('bleClassifyScan'), lr = document.getElementById('bleLongRange');
        if (cls) cls.closest('label').style.display = ['target', 'device-scan', 'probe-scan', 'randomization-detection', 'baseline'].includes(v) ? '' : 'none';
        if (lr) lr.closest('label').style.display = ['deauth', 'csi-motion'].includes(v) ? 'none' : '';
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        if (lr && v === 'fpv-video') lr.closest('label').style.display = 'none';
)HTML"
#endif
R"HTML(        document.querySelectorAll('#scanPicker .pick').forEach(t => t.classList.toggle('on', t.dataset.v === v));
        schedOpen(false);
      }
      (function () {
        const p = document.getElementById('scanPicker');
        SCAN_ITEMS.forEach(it => {
          const t = document.createElement('div');
          t.className = 'pick' + (it.g ? ' g-' + it.g : '');
          t.setAttribute('role', 'button');
          t.tabIndex = 0;
          t.dataset.v = it.v;
          t.innerHTML = '<svg viewBox="0 0 24 24">' + (TILE_ICONS[it.v] || '') + '</svg>';
          t.appendChild(document.createTextNode(it.n));
          t.addEventListener('click', () => selectScan(it.v));
          t.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectScan(it.v); } });
          p.appendChild(t);
        });
        const lay = () => {
          const n = SCAN_ITEMS.length;
          p.style.gridTemplateColumns = 'repeat(' + (innerWidth >= 900 ? n : (n % 3 === 0 ? 3 : 4)) + ',1fr)';
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(          [...p.children].slice(-2).forEach(t => { t.style.gridColumn = innerWidth < 900 && n % 4 === 2 ? 'span 2' : ''; });
)HTML"
#endif
R"HTML(        };
        lay();
        addEventListener('resize', lay);
        document.getElementById('detectionMode').addEventListener('change', e => {
          if (scanPick !== 'target' && scanPick !== e.target.value) selectScan(e.target.value);
        });
      })();

      function wlTab(id, btn) {
        ['f', 'af'].forEach(f => { document.getElementById(f).style.display = f === id ? '' : 'none'; });
        document.querySelectorAll('#wlSeg button').forEach(b => b.classList.toggle('on', b === btn));
      }

      const SCHED_REP = { 0: 'Once', 3600: 'Hourly', 21600: 'Every 6 hours', 43200: 'Every 12 hours', 86400: 'Daily', 604800: 'Weekly' };
      const SCHED_TRASH = '<svg viewBox="0 0 24 24"><path d="M4 7h16"/><path d="M9 7V5h6v2"/><path d="M6 7l1 13h10l1-13"/></svg>';
      let schedNodeNow = '';
      function schedLocalFmt(s) {
        const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(s || '');
        if (!m) return s || '';
        const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]));
        return d.toLocaleString([], { timeZone: 'UTC', weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
      }
      function schedOpen(on) {
        if (on) {
          document.getElementById('schScan').value = scanPick;
          const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(schedNodeNow);
          if (m) {
            const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) + 5 * 60000);
            document.getElementById('schAt').value = d.toISOString().slice(0, 16);
          }
          fleetNodeOptions(document.getElementById('schNode'), 'This node');
        }
        document.getElementById('schedSheet').style.display = on ? '' : 'none';
        document.getElementById('schedAddBtn').style.display = on ? 'none' : '';
      }
      function schedLabel(path, q) {
        if (path === '/scan') return 'Target Scan' + (q.get('triangulate') === '1' ? ' (Triangulate)' : '');
        const v = path === '/drone' ? 'drone-detection' : q.get('detection');
        const o = [...document.getElementById('detectionMode').options].find(x => x.value === v);
        return o ? o.textContent : String(v);
      }
      async function schedLoad() {
        let t;
        try {
          const r = await fetch('/schedule?now=' + Math.floor(Date.now() / 1000));
          if (!r.ok) return;
          t = await r.text();
        } catch (e) { return; }
        const lines = t.split('\n');
        const head = (lines[0] || '').split('|');
        schedNodeNow = head[0] || '';
        document.getElementById('schTz').textContent = head[1] || 'UTC';
        const box = document.getElementById('schedList');
        box.innerHTML = '';
        const rows = lines.slice(1).filter(Boolean);
        if (!rows.length) box.innerHTML = '<div class="sched-empty">Nothing scheduled.</div>';
        rows.forEach(full => {
          const cut = full.indexOf('|');
          const local = full.slice(0, cut);
          const ln = full.slice(cut + 1);
          const p = ln.split('|');
          const q = new URLSearchParams(p[3] || '');
          const key = p[2] === '/scan' ? 'target' : p[2] === '/drone' ? 'drone-detection' : q.get('detection');
          const row = document.createElement('div');
          row.className = 'sched-row';
          row.innerHTML = '<span class="card-ico"><svg viewBox="0 0 24 24">' + (TILE_ICONS[key] || '') + '</svg></span><b></b><small></small>' +
            '<button type="button" class="btn icon-btn" title="Remove" aria-label="Remove">' + SCHED_TRASH + '</button>';
          row.querySelector('b').textContent = schedLabel(p[2], q) + ' · ' + Math.round((+q.get('secs') || 0) / 60) + ' min';
          row.querySelector('small').textContent = (SCHED_REP[p[1]] || ('Every ' + Math.round(+p[1] / 3600) + ' hours')) + ' · ' + (local.slice(0, 10) === schedNodeNow.slice(0, 10) ? 'Today, ' : '') + schedLocalFmt(local);
          row.querySelector('button').addEventListener('click', () => schedDel(ln));
          box.appendChild(row);
        });
      }
      async function schedDel(ln) {
        const r = await fetch('/schedule', { method: 'POST', body: new URLSearchParams({ now: Math.floor(Date.now() / 1000), del: ln }) });
        toast(await r.text(), r.ok ? 'success' : 'error');
        schedLoad();
      }
      async function schedAdd() {
        const node = document.getElementById('schNode').value;
        const kind = document.getElementById('schScan').value;
        const mins = parseInt(document.getElementById('schDur').value, 10);
        const at = document.getElementById('schAt').value.slice(0, 16);
        if (!(mins >= 1 && mins <= 1440)) { toast('Duration must be 1 to 1440 minutes', 'error'); return; }
        if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(at)) { toast('Pick a start date and time', 'error'); return; }
        if (schedNodeNow && at < schedNodeNow.slice(0, 16)) { toast('Pick a start time in the future', 'error'); return; }
        let path, fd;
        if (kind === 'target') {
          path = '/scan';
          fd = new FormData(document.getElementById('s'));
          if (fd.get('triangulate') === '1') {
            const tgt = String(fd.get('targetMac') || '').trim() || firstTriangulatableTarget();
            if (!isTriangulateTarget(tgt)) {
              toast('Triangulate is on. Enter a target MAC or add one to the target list.', 'error');
              return;
            }
            fd.set('targetMac', tgt);
          }
        } else {
          path = '/sniffer';
          fd = new FormData(document.getElementById('sniffer'));
          fd.set('detection', kind);
          const _wc = document.getElementById('wifiChannels');
          if (_wc && _wc.value.trim()) fd.set('ch', _wc.value.trim());
          if (kind === 'drone-detection') { path = '/drone'; fd.delete('detection'); }
          if (kind === 'baseline' && !node) {
            const v = id => encodeURIComponent(document.getElementById(id).value);
            await fetch('/baseline/config', {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: `rssiThreshold=${v('baselineRssiThreshold')}&baselineDuration=${v('baselineDuration')}&ramCacheSize=${v('baselineRamSize')}&absenceThreshold=${v('absenceThreshold')}&reappearanceWindow=${v('reappearanceWindow')}&rssiChangeDelta=${v('rssiChangeDelta')}&trilat=${document.getElementById('baselineTrilat').checked ? '1' : '0'}&trilatSecs=${v('baselineTrilatSecs')}`
            }).catch(() => {});
          }
        }
        fd.delete('forever');
        fd.set('secs', String(mins * 60));
        const body = new URLSearchParams(fd).toString();
        if (node) {
          const rr = await fetch('/api/fleet/send', { method: 'POST', body: new URLSearchParams({ node, cmd: `SCHED_ADD:${at}|${document.getElementById('schRep').value}|${path}|${body}` }) });
          toast((await rr.text()) + (rr.ok ? '. The reply shows in Fleet.' : ''), rr.ok ? 'success' : 'error');
          if (rr.ok) schedOpen(false);
          return;
        }
        const r = await fetch('/schedule', {
          method: 'POST',
          body: new URLSearchParams({ now: Math.floor(Date.now() / 1000), at, period: document.getElementById('schRep').value, path, body })
        });
        toast(await r.text(), r.ok ? 'success' : 'error');
        if (r.ok) { schedOpen(false); schedLoad(); }
      }
      selectScan(scanPick);
      schedLoad();
      setInterval(() => { if (pageActive('scan')) schedLoad(); }, 30000);

      document.addEventListener('click', e => {
        const a = e.target.closest('a[href="/stop"]');
        if (!a) return;
        stopScan(e);
      });

      document.addEventListener('click', e => {
        const a = e.target.closest('a[href="/mesh-test"]');
        if (!a) return;
        e.preventDefault();
        fetch('/mesh-test').then(r => r.text()).then(t => toast('Mesh test sent'));
      });
        
      // Mode status updates
      document.querySelector('#s select[name="mode"]')?.addEventListener('change', updateModeStatus);
      document.getElementById('randomizationMode')?.addEventListener('change', updateModeStatus);
      document.getElementById('deviceScanMode')?.addEventListener('change', updateModeStatus);
      document.getElementById('detectionMode')?.addEventListener('change', updateModeStatus);


      // Battery Saver Functions
      async function enableBatterySaver() {
        const interval = document.getElementById('batterySaverInterval').value;
        try {
          const r = await fetch('/battery-saver?action=start&interval=' + interval);
          const t = await r.text();
          toast('Battery saver enabled with ' + interval + ' min heartbeat');
          updateBatterySaverStatus();
        } catch(e) {
          toast('Error: ' + e.message);
        }
      }

      async function disableBatterySaver() {
        try {
          const r = await fetch('/battery-saver?action=stop');
          const t = await r.text();
          toast('Battery saver disabled');
          updateBatterySaverStatus();
        } catch(e) {
          toast('Error: ' + e.message);
        }
      }

      async function updateBatterySaverStatus() {
        try {
          const r = await fetch('/battery-saver?action=status');
          const data = await r.json();
          const el = document.getElementById('batterySaverStatus');
          if (data.enabled) {
            el.style.background = 'rgba(0,200,100,0.2)';
            el.style.color = 'var(--c-ok)';
            el.innerHTML = 'ACTIVE - Heartbeat every ' + data.interval + ' min | Next: ' + data.nextHeartbeat + 's';
          } else {
            el.style.background = 'rgba(0,0,0,0.2)';
            el.style.color = '#888';
            el.innerHTML = 'INACTIVE';
          }
        } catch(e) {}
      }


      // ---- Data Tab ----
      var dataRows=[],dataFiltered=[],dataCols=[],dataPage=0,dataSortCol=-1,dataSortAsc=false,dataSearchTimer=null;
      var DATA_PAGE_SIZE=50,DATA_CHUNK=32768,dataCursor=0,dataGen=0,dataBusy=false,dataSkipped=0,dataSrv=null,dataSrvTok=0;
      function dataSrvLoad(cfg,fresh){
        var tok=++dataSrvTok,area=document.getElementById('dataArea'),q=document.getElementById('dataSearch').value.trim();
        var u=cfg.view+(cfg.view.indexOf('?')>=0?'&':'?')+'off='+dataPage*DATA_PAGE_SIZE+'&lim='+DATA_PAGE_SIZE+'&asc='+(dataSortAsc?1:0)+(fresh?'&fresh=1':'')
          +(cfg.fmt==='jsonl'?(dataSortCol>=0?'&sortk='+encodeURIComponent(dataCols[dataSortCol]):'')+'&keys='+encodeURIComponent(cfg.keys.join(','))+(cfg.top?'&top='+encodeURIComponent(cfg.top[0]):'')+(dataCampTag?'&ctag='+encodeURIComponent(dataCampTag):'')
            :'&sort='+(dataSortCol<0?9:dataSortCol))
          +(q?'&q='+encodeURIComponent(q):'')+(dataRange?'&from='+Math.max(0,Math.floor(dataRange[0]))+'&to='+Math.floor(dataRange[1]):'');
        var pb=document.getElementById('dataPrevBtn'),nb=document.getElementById('dataNextBtn'),info=document.getElementById('dataPageInfo');
        if(pb) pb.disabled=true;
        if(nb) nb.disabled=true;
        var slow=setTimeout(function(){
          if(tok!==dataSrvTok) return;
          if(dataRows.length&&info&&document.getElementById('data-table')) info.textContent='Reading the list from the SD card.';
          else area.innerHTML='<div class="data-empty">Reading the list from the SD card.</div>';
        },1500);
        return fetch(u).then(function(r){if(!r.ok) throw new Error(r.status);return r.json();}).then(function(d){
          clearTimeout(slow);
          if(tok!==dataSrvTok||!dataSrv) return;
          if(d.error) throw new Error(d.error);
          dataSrv.total=d.total;dataSrv.first=d.first;dataSrv.last=d.last;dataSrv.top=d.top||[];
          dataRows=d.rows;dataFiltered=d.rows;
          dataSummarize();renderDataTable(cfg);
        }).catch(function(e){clearTimeout(slow);console.warn('[DATA] device list page failed',e);if(tok===dataSrvTok) area.innerHTML='<div class="data-empty">No data available.</div>';});
      }
      function dataChunked(cfg){return cfg.fmt==='jsonl'||cfg.fmt==='text';}
      function dataParseChunk(text,cfg){
        var out=[],lines=text.split('\n');
        for(var i=0;i<lines.length;i++){
          var line=lines[i];if(!line.trim())continue;
          if(cfg.fmt==='text'){var m=line.match(/^\[([^\]]+)\]\s*(.*)$/);out.push(m?{_time:m[1],_msg:m[2]}:{_time:'',_msg:line});}
          else{try{out.push(JSON.parse(line));}catch(e){dataSkipped++;}}
        }
        return out.reverse();
      }
      function dataFetchChunk(cfg,before){
        var u=cfg.url+'?bytes='+DATA_CHUNK+(before!=null?'&before='+before:'');
        return fetch(u).then(function(r){
          if(!r.ok) throw new Error(r.status);
          var s=parseInt(r.headers.get('X-Start'),10);
          return r.text().then(function(t){return {start:isNaN(s)?0:s,rows:dataParseChunk(t,cfg)};});
        });
      }
      var dataRange=null,dataCampTag='',dataCamps=[];
      function dataEpoch(v){
        if(typeof v==='number') return v>946684800?v:null;
        if(typeof v==='string'&&/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d/.test(v)){var e=nodeLocalToEpoch(v.slice(0,19).replace(' ','T'));return isNaN(e)?null:e;}
        return null;
      }
      function dataRowSpan(row){
        var lo=dataEpoch(row.first);if(lo===null)lo=dataEpoch(row.t);if(lo===null)lo=dataEpoch(row.timestamp);if(lo===null)lo=dataEpoch(row._time);if(lo===null)lo=dataEpoch(row.epoch);
        var hi=dataEpoch(row.last);
        return lo===null&&hi===null?null:[lo===null?hi:lo,hi===null?lo:hi];
      }
      function dataInRange(row){
        if(!dataRange) return true;
        if(dataCampTag&&typeof row._msg==='string'&&row._msg.indexOf(dataCampTag)===0) return true;
        if(dataCampTag&&row.campaign&&'[C:'+row.campaign+']'===dataCampTag) return true;
        var s=dataRowSpan(row);
        return !!s&&s[1]>=dataRange[0]&&s[0]<=dataRange[1];
      }
      function dataGroupVal(row,k){
        var v=row[k];
        if(k==='_msg'&&typeof v==='string') v=v.replace(/^\[C:[^\]]*\]\s*/,'').split(/[\s:]/)[0];
        return v;
      }
      function dataSummarize(){
        var el=document.getElementById('dataSummary');if(!el) return;
        var n=dataSrv?dataSrv.total:dataFiltered.length;if(!n){el.textContent='';return;}
        var cfg=DATA_SETS[document.getElementById('dataSet').value],tk=cfg&&cfg.top;
        var lo=Infinity,hi=-Infinity,macs={},grp={};
        if(dataSrv){
          if(dataSrv.first) lo=dataSrv.first;if(dataSrv.last) hi=dataSrv.last;
          (dataSrv.top||[]).forEach(function(p){grp[p[0]]=p[1];});
        } else dataFiltered.forEach(function(r){
          var s=dataRowSpan(r);if(s){if(s[0]<lo)lo=s[0];if(s[1]>hi)hi=s[1];}
          var m=r.mac||r.src;if(m)macs[m]=1;
          if(tk){var g=dataGroupVal(r,tk[0]);if(g)grp[g]=(grp[g]||0)+1;}
        });
        var fmt=nodeTime;
        var topK=Object.keys(grp).sort(function(a,b){return grp[b]-grp[a];}).slice(0,3);
        var top=topK.length&&grp[topK[0]]>1?topK.map(function(k){return k+' '+grp[k];}).join(' · '):'';
        var he=function(s){return String(s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});};
        var tile=function(l,v,c,h){return '<div class="dn-tile'+(c?' '+c:'')+'"><small>'+he(l)+'</small><div title="'+he(v)+'">'+(h||he(v))+'</div></div>';};
        var topHtml=topK.map(function(k){return he(k)+' <b>'+grp[k]+'</b>';}).join('<br>');
        el.innerHTML=tile(dataCursor>0?'Rows loaded':'Rows',String(n))
          +(dataSrv?'':Object.keys(macs).length?tile('Unique MACs',String(Object.keys(macs).length)):'')
          +(lo<=hi?tile('First',fmt(lo),'sm')+tile('Last',fmt(hi),'sm'):'')
          +(top?tile(tk[1],top,'wide',topHtml):'');
        privacyApply(el);
      }
      var DATA_INFO={
        devicedb:['All Devices','Every Wi-Fi and BLE device this node has logged.'],
        probedb:['Probe Devices','Devices that sent probe requests, with the network names they asked for.'],
        probes:['Probe Events','Each probe request, one row per frame.'],
        deauth:['Deauth Attacks','Deauthentication and disassociation frames this node detected.'],
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(        drones:['Drone Detections','Remote ID broadcasts from drones, and analog FPV finds.'],
)HTML"
#else
R"HTML(        drones:['Drone Detections','Remote ID broadcasts from drones.'],
)HTML"
#endif
R"HTML(        vibrations:['Vibration Events','Tamper sensor triggers.'],
        baseline:['Baseline Stats','Device count and settings of the current baseline.'],
        syslog:['System Log','Boot, mesh and storage messages from this node.'],
        incidents:['Sentinel Incidents','Incidents logged by Sentinel.']
      };
      function dataNavSync(id){
        document.querySelectorAll('#dataNav button[data-ds]').forEach(function(b){b.classList.toggle('active',b.dataset.ds===id);});
        var camp=id==='campaigns';
        var dv=document.getElementById('dataView'),cv=document.getElementById('campView');
        if(dv)dv.style.display=camp?'none':'';
        if(cv)cv.style.display=camp?'':'none';
        var info=DATA_INFO[id];
        if(info){document.getElementById('dataTitle').textContent=info[0];document.getElementById('dataDesc').textContent=info[1];}
      }
      function dataPick(id){
        if(id==='campaigns'){dataNavSync(id);return;}
        document.getElementById('dataSet').value=id;
        loadDataSet();
      }
      function onDataRangeSel(v){
        var s=parseInt(v,10);
        document.getElementById('dataFrom').value=s?dataLocalInput(Math.floor(Date.now()/1000)-s):'';
        document.getElementById('dataTo').value='';
        onDataRange();
      }
      var NODE_TZ_IANA={'HST10':'Pacific/Honolulu','AKST9AKDT,M3.2.0,M11.1.0':'America/Anchorage','MST7':'America/Phoenix','CST6':'America/Regina',
        'PST8PDT,M3.2.0,M11.1.0':'America/Los_Angeles','MST7MDT,M3.2.0,M11.1.0':'America/Denver','CST6CDT,M3.2.0,M11.1.0':'America/Chicago',
        'EST5EDT,M3.2.0,M11.1.0':'America/New_York','GMT0BST,M3.5.0/1,M10.5.0':'Europe/London','CET-1CEST,M3.5.0,M10.5.0/3':'Europe/Paris',
        'EET-2EEST,M3.5.0/3,M10.5.0/4':'Europe/Helsinki'};
      var nodeTz={abbr:'UTC',off:0,std:'UTC',dst:'',stdOff:0,fmt:null};
      var nodeNowAt={e:0,at:0};
      function nodeNow(){return nodeNowAt.e?nodeNowAt.e+(Date.now()-nodeNowAt.at)/1000:0;}
      function resAbs(secsAgo){var n=nodeNow();return n?evFmt(Math.floor(n-secsAgo)):'';}
      function nodeTzSet(d){
        if(d&&typeof d.now==='number'&&d.now>1609459200) nodeNowAt={e:d.now,at:Date.now()};
        if(!d||typeof d.tzOff!=='number')return;
        var m=/^([A-Za-z]+)(-?\d+)([A-Za-z]+)?/.exec(d.tzPosix||''),fmt=null,z=NODE_TZ_IANA[d.tzPosix||''];
        if(z){try{fmt=new Intl.DateTimeFormat('en-US',{timeZone:z,hourCycle:'h23',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});}catch(e){console.warn('[TZ]',z,e);}}
        nodeTz={abbr:d.tz||'UTC',off:d.tzOff,std:m?m[1]:(d.tz||'UTC'),dst:m&&m[3]?m[3]:'',stdOff:m?-parseInt(m[2],10)*3600:d.tzOff,fmt:fmt};
        var l=document.getElementById('dataTzLbl');if(l)l.textContent='Times shown in '+nodeTz.abbr;
      }
      function nodeOff(e){
        if(!nodeTz.fmt)return nodeTz.off;
        var p={};nodeTz.fmt.formatToParts(new Date(e*1000)).forEach(function(x){p[x.type]=x.value;});
        return Date.UTC(+p.year,p.month-1,+p.day,+p.hour,+p.minute,+p.second)/1000-Math.floor(e);
      }
      function nodeAbbr(off){return nodeTz.fmt?(off===nodeTz.stdOff||!nodeTz.dst?nodeTz.std:nodeTz.dst):nodeTz.abbr;}
      function nodeTime(e){var o=nodeOff(e);return new Date((e+o)*1000).toISOString().replace('T',' ').substring(0,19)+' '+nodeAbbr(o);}
      function nodeLocalToEpoch(s){var u=Date.parse(s+'Z')/1000;return isNaN(u)?NaN:u-nodeOff(u-nodeTz.off);}
      function dataLocalInput(e){return new Date((e+nodeOff(e))*1000).toISOString().slice(0,19);}
      function onDataRange(){
        var f=document.getElementById('dataFrom').value,t=document.getElementById('dataTo').value;
        document.getElementById('dataCampaign').value='';dataCampTag='';
        document.getElementById('campExport').disabled=true;
        dataRange=(f||t)?[f?nodeLocalToEpoch(f):0,t?nodeLocalToEpoch(t):4102444800]:null;
        loadDataSet();
      }
      function onDataCampaign(){
        var i=document.getElementById('dataCampaign').value,c=dataCamps[i];
        dataRange=c?[c.from,c.to||4102444800]:null;dataCampTag=c?'[C:'+c.name+']':'';
        document.getElementById('dataFrom').value=c&&c.from?dataLocalInput(c.from):'';
        document.getElementById('dataTo').value=c&&c.to?dataLocalInput(c.to):'';
        document.getElementById('campExport').disabled=!c;
        loadDataSet();
      }
      function campHdrSet(name){
        var el=document.getElementById('campStatusHdr');if(!el) return;
        el.style.display=name?'':'none';el.textContent=name?'REC '+name:'REC';
        var st=document.getElementById('campState');if(st)st.textContent=name?'Recording: '+name:'No active campaign';
      }
      async function campHdrStop(){
        if(!await ahConfirm('Stop the campaign on this node?')) return;
        dataCfgPost('stop=1').then(function(ok){if(ok)toast('Campaign stopped','success');});
      }
      function campNodesRender(peers){
        var box=document.getElementById('campNodes');if(!box) return;
        var ids=fleetNodeIds(peers);
        if(!ids.length){box.innerHTML='';box.style.display='none';return;}
        var keep={'':1},had=box.childElementCount>0;
        if(had){keep={};box.querySelectorAll('input:checked').forEach(function(c){keep[c.value]=1;});}
        box.innerHTML='';box.style.display='flex';
        [''].concat(ids).forEach(function(id){
          var l=document.createElement('label');l.style.cssText='display:flex;align-items:center;gap:8px;margin:0;cursor:pointer;text-transform:none;font-weight:500;color:var(--txt);';
          var c=document.createElement('input');c.type='checkbox';c.value=id;c.checked=!!keep[id];
          l.appendChild(c);l.appendChild(document.createTextNode(id||'This node'));box.appendChild(l);
        });
      }
      async function campExport(){
        var i=document.getElementById('dataCampaign').value,c=dataCamps[i];if(!c) return;
        var btn=document.getElementById('campExport');btn.disabled=true;
        var out=[],n=0;
        for(var ds in DATA_SETS){
          var cfg=DATA_SETS[ds];if(!dataChunked(cfg)) continue;
          var t='';
          try{var r=await fetch(cfg.url);t=r.ok?await r.text():'';}catch(e){t='';}
          var keep=t.split('\n').filter(function(l){var row=l.trim()&&dataParseChunk(l,cfg)[0];return row&&dataInRange(row);});
          if(keep.length){out.push('### '+ds+' ('+keep.length+')');out=out.concat(keep);n+=keep.length;}
        }
        btn.disabled=false;
        if(!n){toast('No rows for '+c.name,'warning');return;}
        var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([out.join('\n')+'\n'],{type:'text/plain'}));
        a.download='campaign-'+c.name+'.txt';document.body.appendChild(a);a.click();a.remove();
        toast(n+' rows exported','success');
      }
      function loadCampaigns(){
        fetch('/data-cfg').then(function(r){return r.json();}).then(function(d){
          nodeTzSet(d);
          ['bleClassify','bleClassifyScan'].forEach(function(id){var cb=document.getElementById(id);if(cb)cb.checked=!!d.bleClassify;});
          var lr=document.getElementById('bleLongRange');if(lr)lr.checked=!!d.bleLongRange;
          document.getElementById('campState').textContent=d.campaign?'Recording: '+d.campaign:'No active campaign';
          campHdrSet(d.campaign);
        }).catch(function(e){console.error('[DATA] /data-cfg failed:',e);});
        fetch('/api/mesh').then(function(r){return r.json();}).then(function(d){campNodesRender(d&&d.peers);}).catch(fleetFetchFailed);
        fetch('/api/campaigns.csv').then(function(r){return r.ok?r.text():'';}).then(function(t){
          var open={};dataCamps=[];
          t.split('\n').forEach(function(l){
            var p=l.trim().split(',');if(p.length<3||!p[1])return;var e=+p[2]||0;
            if(p[0]==='START'){open[p[1]]={name:p[1],from:e,to:0};dataCamps.push(open[p[1]]);}
            else if(p[0]==='STOP'&&open[p[1]]){open[p[1]].to=e;delete open[p[1]];}
          });
          var sel=document.getElementById('dataCampaign'),cur=sel.value;
          sel.innerHTML='<option value="">All time</option>'+dataCamps.map(function(c,i){
            return '<option value="'+i+'">'+String(c.name).replace(/[&<>"']/g,'')+(c.from?' · '+nodeTime(c.from).substring(0,10):'')+(c.to?'':' (active)')+'</option>';
          }).join('');
          sel.value=cur;
        }).catch(function(e){console.error('[DATA] campaigns.csv failed:',e);});
      }
      function dataCfgPost(body){
        return fetch('/data-cfg',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body})
          .then(function(r){return r.ok?r.json():r.text().then(function(t){throw new Error(t);});})
          .then(function(){loadCampaigns();return true;}).catch(function(e){toast(e.message||'Failed','error');return false;});
      }
      function saveBleClassify(el){dataCfgPost('bleClassify='+(el.checked?1:0));}
      function saveBleLongRange(el){dataCfgPost('bleLongRange='+(el.checked?1:0));}
      function dataRefilter(){
        var q=document.getElementById('dataSearch').value.toLowerCase();
        dataFiltered=dataRows.filter(function(row){
          if(!dataInRange(row)) return false;
          if(!q) return true;
          for(var c=0;c<dataCols.length;c++){var v=getVal(row,dataCols[c]);if(v!==undefined&&v!==null&&String(v).toLowerCase().indexOf(q)>=0) return true;}
          return false;
        });
        if(dataSortCol>=0){
          var key=dataCols[dataSortCol];
          dataFiltered.sort(function(a,b){
            var av=getVal(a,key),bv=getVal(b,key);
            if(av===undefined||av===null) av='';if(bv===undefined||bv===null) bv='';
            if(typeof av==='number'&&typeof bv==='number') return dataSortAsc?av-bv:bv-av;
            av=String(av).toLowerCase();bv=String(bv).toLowerCase();
            return dataSortAsc?av.localeCompare(bv):bv.localeCompare(av);
          });
        }
        dataSummarize();
      }
      function dataLoadOlder(cfg,need){
        var gen=dataGen;dataBusy=true;
        return dataFetchChunk(cfg,dataCursor).then(function(c){
          if(gen!==dataGen) return;
          dataCursor=c.start<dataCursor?c.start:0;
          dataRows=dataRows.concat(c.rows);dataRefilter();
          if(dataFiltered.length<need&&dataCursor>0) return dataLoadOlder(cfg,need);
        }).finally(function(){if(gen===dataGen) dataBusy=false;});
      }
      var DATA_SETS={
        devicedb:{url:'/api/devicedb',view:'/api/devicedb/view',clear:'/api/devicedb/clear',fmt:'json',top:['vendor','Top vendors'],
          cols:['MAC','Type','Vendor','Name','RSSI','Ch','Sessions','Seen','First','Last','Rand'],
          keys:['mac','ble','vendor','name','rssi','ch','sessions','seen','first','last','rand']},
        probedb:{url:'/api/probedb',view:'/api/probedb/view',clear:'/api/probedb/clear',fmt:'json',top:['vendor','Top vendors'],
          cols:['MAC','Type','Vendor','Name','RSSI','Ch','Sessions','Seen','First','Last','SSIDs','Rand'],
          keys:['mac','ble','vendor','name','rssi','ch','sessions','seen','first','last','ssids','rand']},
        probes:{url:'/api/probes.jsonl',view:'/api/logview?log=probes',clear:'/api/probes/clear',fmt:'jsonl',top:['v','Top vendors'],
          cols:['Time','MAC','Type','RSSI','Ch','Count','Vendor','Name','SSIDs','Rand','Hit'],
          keys:['t','mac','ble','rssi','ch','cnt','v','n','ss','rand','hit']},
        deauth:{url:'/api/deauth.jsonl',view:'/api/logview?log=deauth',clear:'/api/deauth/clear',fmt:'jsonl',top:['src','Top senders'],
          cols:['Time','Src','Dst','BSSID','RSSI','Ch','Reason','Type'],
          keys:['t','src','dst','bssid','rssi','ch','reason','_type']},
        drones:{url:'/api/drones.jsonl',view:'/api/logview?log=drones',clear:'/api/drones/clear',fmt:'jsonl',
          cols:['Time','MAC','RSSI','UAV ID','Type','Lat','Lon'],
          keys:['timestamp','mac','rssi','uav_id','type','lat','lon']},
        vibrations:{url:'/api/vibrations.jsonl',view:'/api/logview?log=vibrations',clear:'/api/vibrations/clear',fmt:'jsonl',
          cols:['Time','Uptime','Pulses','Lat','Lon'],
          keys:['t','uptime_ms','pulses','lat','lon']},
        baseline:{url:'/baseline/config',clear:'/baseline/reset',fmt:'baseline',cols:[],keys:[]},
        syslog:{url:'/api/antihunter.log',clear:'/api/antihunter.log/clear',fmt:'text',top:['_msg','Top types'],
          cols:['Time','Message'],keys:['_time','_msg']},
        incidents:{url:'/api/incidents.jsonl',view:'/api/logview?log=incidents',clear:'/api/incidents/clear',fmt:'jsonl',top:['type','Top types'],
          cols:['Uptime','Node','Src','Type','Raw','Evidence'],
          keys:['ts','node','src','type','raw','ev']}
      };
      let _saData=null;
      function refreshSentinelAnalysis(){ _saData=null; loadSentinelAnalysis(); }
      async function clearSentinelAnalysis(){
        if(!await ahConfirm('Clear all Sentinel incidents from memory and SD?'))return;
        await fetch('/api/incidents',{method:'DELETE'}); _saData=null; loadSentinelAnalysis();
      }
      async function loadSentinelAnalysis(){
        const area=document.getElementById('saArea'); if(!area)return;
        if(!_saData){
          const r=await fetch('/api/incidents.jsonl');
          const t=r.ok?await r.text():'';
          _saData=t.split('\n').filter(x=>x.trim()).map(x=>{try{return JSON.parse(x)}catch(_){return null}}).filter(x=>x);
          const sel=document.getElementById('saType'); const cur=sel?sel.value:'ALL';
          const types=[...new Set(_saData.map(x=>x.type).filter(Boolean))].sort();
          if(sel){sel.innerHTML='<option value="ALL">All Types</option>'+types.map(t=>`<option>${t}</option>`).join(''); sel.value=cur||'ALL';}
        }
        const ty=(document.getElementById('saType')||{}).value||'ALL';
        const q=((document.getElementById('saSearch')||{}).value||'').toLowerCase();
        let rows=_saData.filter(x=>(ty==='ALL'||x.type===ty)&&(!q||JSON.stringify(x).toLowerCase().includes(q)));
        const total=rows.length; rows=rows.slice(-300).reverse();
        // Per-type breakdown over the search-filtered set (ignores type filter so
        // you can see the whole distribution while drilled into one type).
        const base=_saData.filter(x=>!q||JSON.stringify(x).toLowerCase().includes(q));
        const counts={}; base.forEach(x=>{const t=x.type||'?';counts[t]=(counts[t]||0)+1;});
        const SEVC={crit:'#fb7185',high:'#fb923c',med:'#facc15',info:'#38bdf8'};
        const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
        const fmtWhen=r=>{
          if(r.epoch&&r.epoch>946684800)return nodeTime(r.epoch).substring(5);
          const s=Math.floor((r.ts||0)/1000),h=Math.floor(s/3600),m=Math.floor(s%3600/60),ss=s%60;
          return (h?h+'h':'')+(m?m+'m':'')+ss+'s up';
        };
        const detailOf=r=>{
          let d=r.raw||'';
          if(r.type&&d.startsWith(r.type+':'))d=d.slice(r.type.length+1);
          if(r.src&&r.src!=='local'&&d.startsWith(r.src))d=d.slice(r.src.length).replace(/^:/,'');
          return d;
        };
        const breakdown=Object.keys(counts).sort((a,b)=>counts[b]-counts[a]).map(t=>{
          const sv=_saSev(t); const on=(ty===t);
          return `<span class="sa-chip" style="border-color:${SEVC[sv]};color:${on?'#fff':SEVC[sv]};background:${on?SEVC[sv]+'33':'transparent'};" onclick="(()=>{const s=document.getElementById('saType');if(s){s.value='${on?'ALL':t}';loadSentinelAnalysis();}})()">${esc(t.replace(/_/g,' '))}<span style="opacity:.6;margin-left:6px;">${counts[t]}</span></span>`;
        }).join('');
        const chipBar=`<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">${breakdown}</div>`;
        if(!rows.length){area.innerHTML=chipBar+'<div class="data-empty">No incidents.</div>';privacyApply(area);return;}
        const hasPeer=_saData.some(x=>x.src&&x.src!=='local');
        area.innerHTML=chipBar
          +`<div style="font-size:11px;color:var(--mut);margin-bottom:8px;">${total} incident${total!=1?'s':''}${ty!=='ALL'?' · '+ty:''}</div>`
          +'<div class="sa-wrap"><table class="sa-tbl"><thead><tr><th>Time</th><th>Sev</th><th>Type</th>'+(hasPeer?'<th>Source</th>':'')+'<th>Detail</th><th>Node</th></tr></thead><tbody>'
          +rows.map(r=>{const sv=_saSev(r.type||'');return `<tr><td class="sa-when">${esc(fmtWhen(r))}</td><td><span class="sa-pill sa-${sv}">${sv.toUpperCase()}</span></td><td class="sa-type" style="color:${_atkColor(r.type)};">${esc(r.type)}</td>`+(hasPeer?`<td class="sa-mac">${esc(r.src)}</td>`:'')+`<td class="sa-detail">${esc(detailOf(r))}${r.ev?`<div class="sa-ev">${esc(evText(r.ev))}</div>`:''}</td><td><span class="sa-node">${esc(r.node)}</span></td></tr>`;}).join('')
          +'</tbody></table></div>';
        privacyApply(area);
      }
      // Prefix-based severity for sentinel incident types (mirrors detector card sev).
      function _saSev(t){
        t=(t||'').toUpperCase();
        if(/^(PMKID|SAE_DOS|KARMA|EAPOL_BAIT|KRACK|PMKID_FORGE|ATTACKER)/.test(t))return 'crit';
        if(/^(DEAUTH|BEACON|EVILTWIN|SSID_CONFUSION|PROBE_FLOOD|OWE_ABUSE|RID|JAMMING|MESH_)/.test(t))return 'high';
        if(/^(FRAG|ASSOC_SLEEP)/.test(t))return 'med';
        return 'info';
      }
      function loadDataSet(){
        var ds=document.getElementById('dataSet').value;
        dataNavSync(ds);
        var cfg=DATA_SETS[ds];
        var area=document.getElementById('dataArea');
        area.innerHTML='<div class="data-empty">Loading...</div>';
        document.getElementById('dataSummary').textContent='';
        document.getElementById('dataPager').style.display='none';
        document.getElementById('dataSearch').value='';
        var exp=document.getElementById('dataExport');
        exp.href=cfg.url;
        exp.download=ds+(cfg.fmt==='text'?'.log':cfg.fmt==='json'||cfg.fmt==='baseline'?'.json':'.jsonl');
        document.getElementById('dataClear').style.display=cfg.clear?'':'none';
        ['dataSearch','dataRangeSel','dataPriv'].forEach(function(id){document.getElementById(id).style.display=cfg.fmt==='baseline'?'none':'';});
        dataGen++;dataCursor=0;dataBusy=false;dataSrv=null;dataSrvTok++;
        if(cfg.view){dataSrv={};dataRows=[];dataFiltered=[];dataCols=cfg.keys;dataPage=0;dataSortCol=cfg.keys.indexOf('last');dataSortAsc=false;dataSrvLoad(cfg,true);return;}
        if(dataChunked(cfg)){
          var gen=dataGen;
          dataFetchChunk(cfg,null).then(function(c){
            if(gen!==dataGen) return;
            dataRows=c.rows;dataCursor=c.start;dataCols=cfg.keys;dataPage=0;dataSortCol=-1;dataSortAsc=false;
            var tk=dataCols.indexOf('last')>=0?'last':dataCols.indexOf('timestamp')>=0?'timestamp':dataCols.indexOf('t')>=0?'t':null;
            if(tk){dataSortCol=dataCols.indexOf(tk);dataSortAsc=false;}
            dataRefilter();
            if(dataFiltered.length<DATA_PAGE_SIZE&&dataCursor>0) return dataLoadOlder(cfg,DATA_PAGE_SIZE).then(function(){if(gen===dataGen) renderDataTable(cfg);});
            renderDataTable(cfg);
          }).catch(function(e){if(gen===dataGen) area.innerHTML='<div class="data-empty">No data available.</div>';});
          return;
        }
        fetch(cfg.url).then(function(r){
          if(!r.ok) throw new Error(r.status);
          return r.text();
        }).then(function(text){
          if(cfg.fmt==='baseline'){renderBaseline(text);return;}
          if(cfg.fmt==='text'){parseLogData(text,cfg);return;}
          if(cfg.fmt==='json'){dataRows=JSON.parse(text);}
          else{var lines=text.trim().split('\n');dataRows=[];for(var i=0;i<lines.length;i++){if(lines[i].trim()){try{dataRows.push(JSON.parse(lines[i]));}catch(e){}}}}
          dataCols=cfg.keys;dataPage=0;dataSortCol=-1;dataSortAsc=false;
          dataRefilter();
          var tk=dataCols.indexOf('last')>=0?'last':dataCols.indexOf('timestamp')>=0?'timestamp':dataCols.indexOf('t')>=0?'t':null;
          if(tk){var ci=dataCols.indexOf(tk);dataSortCol=ci;dataSortAsc=false;dataFiltered.sort(function(a,b){return(getVal(b,tk)||0)-(getVal(a,tk)||0);});}
          renderDataTable(cfg);
        }).catch(function(e){area.innerHTML='<div class="data-empty">No data available.</div>';});
      }
      function evText(ev){
        if(!ev||typeof ev!=='object') return '';
        var parts=[];
        Object.keys(ev).forEach(function(k){
          if(k==='reason') return;
          var v=ev[k];
          if(Array.isArray(v)){
            if(!v.length) return;
            parts.push(k+': '+v.map(function(x){return x&&typeof x==='object'?Object.keys(x).map(function(kk){return x[kk];}).join(' '):String(x);}).join(', '));
          } else if(v&&typeof v==='object'){
            parts.push(k+': '+Object.keys(v).map(function(kk){return kk+'='+v[kk];}).join(' '));
          } else parts.push(k+'='+v);
        });
        return parts.join(' · ');
      }
      function htmlEsc(s){return String(s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
      function getVal(row,key){
        if(key==='_type') return row.disassoc?'DISASSOC':'DEAUTH';
        if(key==='ev') return row.ev?evText(row.ev):'';
        return row[key];
      }
      function fmtCell(val,key){
        if(val===undefined||val===null||val==='') return '-';
        if(key==='t'||key==='timestamp'||key==='first'||key==='last'){
          if(typeof val==='number'&&val>946684800) return nodeTime(val);
          if(typeof val==='number'&&val>0){var s=val%60,m=Math.floor(val/60)%60,h=Math.floor(val/3600);return (h?h+'h ':'')+(m?m+'m ':'')+s+'s (uptime)';}
          if(typeof val==='number') return '-';
          return htmlEsc(val);
        }
        if(key==='rssi'){var cls=val>-50?'rssi-good':val>-70?'rssi-mid':'rssi-bad';return '<span class="'+cls+'">'+val+' dBm</span>';}
        if(key==='ble') return val?'BLE':'WiFi';
        if(key==='ch') return val?String(val):'-';
        if(key==='rand') return val?'<span class="rand-yes">Yes</span>':'No';
        if(key==='hit') return val?'<span style="color:var(--dang);font-weight:600">Yes</span>':'No';
        var _priv=(typeof privacyMode!=='undefined'&&privacyMode);
        if(key==='lat'||key==='lon'||key==='latitude'||key==='longitude'){
          if(_priv) return 'REDACTED';
          return htmlEsc(val);
        }
        if(key==='uav_id'||key==='name'){
          if(_priv) return 'REDACTED';
          return htmlEsc(val);
        }
        if(key==='ss'||key==='ssids'){
          if(Array.isArray(val)){if(val.length===0) return '-';var names=_priv?val.map(ssidHash):val;var shown=names.slice(0,2).join(', ');if(names.length>2) shown+=' +'+(names.length-2)+' more';return htmlEsc(shown);}
          return htmlEsc(_priv?ssidHash(String(val)):String(val));
        }
        if(key==='ssid'||key==='last_ssid'){
          return htmlEsc(_priv?ssidHash(String(val)):String(val));
        }
        if(key==='uptime_ms'){var s=Math.floor(val/1000);var m=Math.floor(s/60);s=s%60;var h=Math.floor(m/60);m=m%60;return (h?h+'h ':'')+(m?m+'m ':'')+(s+'s');}
        if(key==='mac'||key==='src'||key==='dst'||key==='bssid'){
          if(typeof privacyMode!=='undefined'&&privacyMode&&typeof val==='string'&&val.length>=17) return 'XX:XX:XX:XX:XX:XX';
        }
        if(key==='_type') return val;
        return htmlEsc(val);
      }
      function renderDataTable(cfg){
        var area=document.getElementById('dataArea');
        if(!dataFiltered.length){area.innerHTML='<div class="data-empty">No records found.</div>';document.getElementById('dataPager').style.display='none';return;}
        var start=dataSrv?0:dataPage*DATA_PAGE_SIZE,end=Math.min(start+DATA_PAGE_SIZE,dataFiltered.length);
        var total=dataSrv?dataSrv.total:dataFiltered.length,shown=dataPage*DATA_PAGE_SIZE;
        var html='<table id="data-table"><thead><tr>';
        for(var c=0;c<cfg.cols.length;c++){
          var arrow='';if(dataSortCol===c) arrow='<span class="sort-arrow">'+(dataSortAsc?'&#9650;':'&#9660;')+'</span>';
          html+='<th onclick="sortDataCol('+c+')">'+cfg.cols[c]+arrow+'</th>';
        }
        html+='</tr></thead><tbody>';
        for(var i=start;i<end;i++){html+='<tr>';for(var c=0;c<dataCols.length;c++){html+='<td>'+fmtCell(getVal(dataFiltered[i],dataCols[c]),dataCols[c])+'</td>';}html+='</tr>';}
        html+='</tbody></table>';area.innerHTML=html;privacyApply(area);
        var pager=document.getElementById('dataPager');
        if(total>DATA_PAGE_SIZE||dataCursor>0){
          pager.style.display='flex';
          document.getElementById('dataPageInfo').textContent='Showing '+(shown+1)+'-'+(shown+end-start)+' of '+total+(dataCursor>0?'+':'')+' rows';
          document.getElementById('dataPrevBtn').disabled=dataPage===0;
          document.getElementById('dataNextBtn').disabled=shown+end-start>=total&&!(dataCursor>0);
        } else { pager.style.display='none'; }
      }
      function sortDataCol(ci){
        var ds=document.getElementById('dataSet').value,cfg=DATA_SETS[ds];
        if(dataSortCol===ci){dataSortAsc=!dataSortAsc;}else{dataSortCol=ci;dataSortAsc=true;}
        if(dataSrv){dataPage=0;dataSrvLoad(cfg,true);return;}
        var key=dataCols[ci];
        dataFiltered.sort(function(a,b){
          var av=getVal(a,key),bv=getVal(b,key);
          if(av===undefined||av===null) av='';if(bv===undefined||bv===null) bv='';
          if(typeof av==='number'&&typeof bv==='number') return dataSortAsc?av-bv:bv-av;
          av=String(av).toLowerCase();bv=String(bv).toLowerCase();
          return dataSortAsc?av.localeCompare(bv):bv.localeCompare(av);
        });
        dataPage=0;renderDataTable(cfg);
      }
      function onDataSearch(){
        clearTimeout(dataSearchTimer);
        dataSearchTimer=setTimeout(function(){
          var ds=document.getElementById('dataSet').value,cfg=DATA_SETS[ds];
          dataPage=0;
          if(dataSrv){dataSrvLoad(cfg,true);return;}
          dataRefilter();
          renderDataTable(cfg);
        },300);
      }
      function dataPagePrev(){
        if(dataPage<=0) return;dataPage--;
        var cfg=DATA_SETS[document.getElementById('dataSet').value];
        if(dataSrv){dataSrvLoad(cfg);return;}
        renderDataTable(cfg);
      }
      function dataPageNext(){
        var ds=document.getElementById('dataSet').value,cfg=DATA_SETS[ds];
        if(dataSrv){if((dataPage+1)*DATA_PAGE_SIZE<dataSrv.total){dataPage++;dataSrvLoad(cfg);}return;}
        if((dataPage+1)*DATA_PAGE_SIZE<dataFiltered.length){dataPage++;renderDataTable(cfg);return;}
        if(dataChunked(cfg)&&dataCursor>0&&!dataBusy){
          var need=(dataPage+2)*DATA_PAGE_SIZE,gen=dataGen;
          dataLoadOlder(cfg,need).then(function(){
            if(gen!==dataGen) return;
            if((dataPage+1)*DATA_PAGE_SIZE<dataFiltered.length) dataPage++;
            renderDataTable(cfg);
          }).catch(function(){toast('Load failed','error');});
        }
      }
      async function clearDataSet(){
        var ds=document.getElementById('dataSet').value,cfg=DATA_SETS[ds];
        if(!cfg.clear) return;
        if(!await ahConfirm('Clear all '+ds+' data? This cannot be undone.')) return;
        fetch(cfg.clear,{method:'POST'}).then(function(r){if(r.ok){toast('Data cleared','success');loadDataSet();}else toast('Clear failed','error');});
      }
      async function clearAllData(){
        if(!await ahConfirm('Clear every dataset in the Data tab? Settings and the baseline stay. This cannot be undone.')) return;
        var keys=Object.keys(DATA_SETS).filter(function(k){return DATA_SETS[k].clear&&k!=='baseline';});
        var res=await Promise.all(keys.map(function(k){return fetch(DATA_SETS[k].clear,{method:'POST'}).then(function(r){return r.ok;}).catch(function(){return false;});}));
        var bad=res.filter(function(ok){return !ok;}).length;
        if(bad) toast(bad+' of '+keys.length+' datasets failed to clear','error');else toast('Data cleared','success');
        loadDataSet();
      }
      function parseLogData(text,cfg){
        dataRows=[];dataCols=cfg.keys;
        var lines=text.trim().split('\n');
        for(var i=0;i<lines.length;i++){var line=lines[i];var m=line.match(/^\[([^\]]+)\]\s*(.*)$/);if(m){dataRows.push({_time:m[1],_msg:m[2]});}else if(line.trim()){dataRows.push({_time:'',_msg:line});}}
        dataRows.reverse();dataFiltered=dataRows.slice();dataPage=0;dataSortCol=-1;dataSortAsc=false;renderDataTable(cfg);
      }
      function renderBaseline(text){
        var area=document.getElementById('dataArea');document.getElementById('dataPager').style.display='none';
        try{var d=JSON.parse(text);
          var t=function(l,v){return '<div class="dn-tile"><small>'+l+'</small><div>'+v+'</div></div>';};
          document.getElementById('dataSummary').innerHTML=t('Status',d.established?'Ready':'Not set')+t('Devices',d.deviceCount||0)+t('Anomalies',d.anomalyCount||0);
          var rows=[['RSSI threshold',d.rssiThreshold+' dBm'],['Baseline time',d.baselineDuration+' s'],['Marked absent after',d.absenceThreshold+' s'],
            ['Reappear window',d.reappearanceWindow+' s'],['RSSI variation',d.rssiChangeDelta+' dB'],['RAM cache',d.ramCacheSize+' devices'],
            ['Triangulate new devices',d.trilat?('On, '+d.trilatSecs+' s'):'Off']];
          area.innerHTML='<table id="data-table"><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>'
            +rows.map(function(r){return '<tr><td>'+r[0]+'</td><td>'+r[1]+'</td></tr>';}).join('')+'</tbody></table>';
        }catch(e){area.innerHTML='<div class="data-empty">No baseline data available.</div>';}
      }

      // ---- Event timeline (Results tab) ----
      var EV_KINDS={device:'Devices',incident:'Sentinel',deauth:'Deauth',drone:'Drones',vibration:'Movement',probe:'Probe hits'};
      var EV_CELLS=(window.innerWidth<600?32:96),evData=[],evDevLo=0,evDevHi=0,evDevView=null,evDevWant='',evType='',evRange=0,evLim=50,evLoadedAt=0,evGen=0;
      function evTime(t){var d=new Date((t+nodeOff(t))*1000),h=d.getUTCHours(),m=d.getUTCMinutes();return (h%12||12)+':'+(m<10?'0':'')+m+' '+(h>=12?'PM':'AM');}
      function evDay(t){var d=new Date((t+nodeOff(t))*1000);return d.getUTCFullYear()*10000+(d.getUTCMonth()+1)*100+d.getUTCDate();}
      function evDayLab(t){
        var now=Math.floor(Date.now()/1000),k=evDay(t);
        if(k===evDay(now)) return 'Today';
        if(k===evDay(now-86400)) return 'Yesterday';
        var d=new Date((t+nodeOff(t))*1000);
        return ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][d.getUTCMonth()]+' '+d.getUTCDate();
      }
      function evFmt(t){var d=new Date((t+nodeOff(t))*1000),h=d.getUTCHours(),m=d.getUTCMinutes();return (d.getUTCMonth()+1)+'/'+d.getUTCDate()+' '+(h%12||12)+':'+(m<10?'0':'')+m+' '+(h>=12?'PM':'AM');}
      function evAdd(k,t,l){if(t&&t>946684800) evData.push({t:t,k:k,l:l});}
      function evJsonl(url,gen,fn){
        return fetch(url+'?bytes='+DATA_CHUNK).then(function(r){return r.ok?r.text():'';}).then(function(t){
          if(gen!==evGen) return;
          t.split('\n').forEach(function(l){if(!l.trim()) return;try{fn(JSON.parse(l));}catch(e){dataSkipped++;}});
        }).catch(function(e){console.warn('[EV] '+url+' failed',e);});
      }
      function evLoad(force){
        if(!document.getElementById('evStrip')) return;
        if(!force&&Date.now()-evLoadedAt<60000) return;
        evLoadedAt=Date.now();var gen=++evGen;evData=[];evDevLo=evDevHi=0;evDevView=null;evDevWant='';evLim=50;
        var jobs=[
          evJsonl('/api/incidents.jsonl',gen,function(r){evAdd('incident',dataEpoch(r.epoch),(r.type||'Incident')+(r.src&&r.src!=='local'?' from '+r.src:''));}),
          evJsonl('/api/deauth.jsonl',gen,function(r){evAdd('deauth',dataEpoch(r.t),(r.disassoc?'Disassoc ':'Deauth ')+(r.src||'')+' to '+(r.dst||''));}),
)HTML"
#ifdef ARDUINO_XIAO_ESP32C5
R"HTML(          evJsonl('/api/drones.jsonl',gen,function(r){evAdd('drone',dataEpoch(r.timestamp),(r.via==='fpv'?'':'Drone ')+(r.uav_id||r.mac||''));}),
)HTML"
#else
R"HTML(          evJsonl('/api/drones.jsonl',gen,function(r){evAdd('drone',dataEpoch(r.timestamp),'Drone '+(r.uav_id||r.mac||''));}),
)HTML"
#endif
R"HTML(          evJsonl('/api/vibrations.jsonl',gen,function(r){evAdd('vibration',dataEpoch(r.t),'Node moved');}),
          evJsonl('/api/probes.jsonl',gen,function(r){if(r.hit) evAdd('probe',dataEpoch(r.t),'Probe hit '+(r.mac||''));})
        ];
        jobs.forEach(function(p){p.then(function(){if(gen===evGen) evRender();});});
        fetch('/api/devicedb/view?tl=1&fresh=1').then(function(r){return r.ok?r.json():{};}).then(function(d){
          if(gen!==evGen) return;
          evDevLo=d.lo||0;evDevHi=d.hi||0;evRender();
        }).catch(function(e){console.warn('[EV] device range failed',e);});
        evRender();
      }
      function evDevEvents(rows){
        var out=[];
        (rows||[]).forEach(function(r){
          var f=dataEpoch(r.first),l=dataEpoch(r.last),n=r.name?' '+r.name:'',span=f&&l&&l-f>60;
          if(l) out.push({t:l,k:'device',l:(span?'Last seen ':'Seen ')+r.mac+n});
          if(span) out.push({t:f,k:'device',l:'First seen '+r.mac+n});
        });
        return out;
      }
      function evEvents(){
        return evData.filter(function(e){return !evType||e.k===evType;}).sort(function(a,b){return a.t-b.t;});
      }
      function evDevFetch(key,from,to,lf,lt,lim){
        if(evDevWant===key) return;
        evDevWant=key;var gen=evGen;
        fetch('/api/devicedb/view?tl=1&tlFrom='+from+'&tlTo='+to+'&cells='+EV_CELLS+'&lf='+lf+'&lt='+lt+'&llim='+lim)
          .then(function(r){if(!r.ok) throw new Error(r.status);return r.json();})
          .then(function(d){if(gen!==evGen||evDevWant!==key) return;evDevView={key:key,cells:d.cells||[],rows:evDevEvents(d.rows)};evRender();})
          .catch(function(e){console.warn('[EV] device events failed',e);if(evDevWant===key) evDevWant='';});
      }
      function evRender(){
        var strip=document.getElementById('evStrip'),list=document.getElementById('evList'),ts=document.getElementById('evType');
        if(!strip) return;
        if(ts&&!ts.options.length){
          ts.innerHTML='<option value="">All types</option>'+Object.keys(EV_KINDS).map(function(k){return '<option value="'+k+'">'+EV_KINDS[k]+'</option>';}).join('');
          ts.value=evType;
        }
        var ev=evEvents(),dev=(!evType||evType==='device')&&evDevHi>0;
        if(!ev.length&&!dev){strip.innerHTML='<div class="res-note">No events yet.</div>';list.innerHTML='';return;}
        var from,to;
        if(evRange){to=Math.floor(Date.now()/1000)+1;from=to-1-evRange;}
        else{
          var lo=ev.length?ev[0].t:evDevLo,hi=ev.length?ev[ev.length-1].t:evDevHi;
          if(dev){if(evDevLo<lo) lo=evDevLo;if(evDevHi>hi) hi=evDevHi;}
          var pad=Math.max(60,Math.ceil((hi-lo)*0.02));from=Math.floor(lo-pad);to=Math.ceil(hi+pad);
        }
        var step=(to-from)/EV_CELLS,cnt=new Array(EV_CELLS).fill(0),max=0,i;
        var dlim=Math.min(evLim+1,200),dkey=[from,to,EV_CELLS,dlim].join(','),dv=dev&&evDevView&&evDevView.key===dkey?evDevView:null;
        if(dev&&!dv) evDevFetch(dkey,from,to,from,to,dlim);
        ev.forEach(function(e){if(e.t<from||e.t>=to) return;var c=Math.min(EV_CELLS-1,Math.floor((e.t-from)/step));cnt[c]++;});
        if(dv) dv.cells.forEach(function(n,c){if(c<EV_CELLS) cnt[c]+=n;});
        cnt.forEach(function(n){if(n>max) max=n;});
        var cells='';
        for(i=0;i<EV_CELLS;i++) cells+='<i class="h'+heatShade(max?cnt[i]/max:0,cnt[i])+'"></i>';
        strip.innerHTML='<div class="csi-heatwrap"><div class="csi-heat">'+cells+'</div><div class="csi-room-lab"><span>'+evFmt(from)+'</span><span>'+evFmt(to)+'</span></div></div>';
        var inRange=function(e){return e.t>=from&&e.t<to;};
        var rows=ev.filter(inRange).concat(dv?dv.rows.filter(inRange):[]).sort(function(a,b){return b.t-a.t;}),more=rows.length>evLim;
        rows=rows.slice(0,evLim);
        var day=0,body='';
        rows.forEach(function(e){
          var k=evDay(e.t);
          if(k!==day){day=k;body+='<tr class="ev-day"><td colspan="3">'+evDayLab(e.t)+'</td></tr>';}
          body+='<tr><td>'+evTime(e.t)+'</td><td>'+EV_KINDS[e.k]+'</td><td>'+htmlEsc(e.l)+'</td></tr>';
        });
        list.innerHTML=rows.length?'<table class="ev-tbl"><tbody>'+body+'</tbody></table>'+(more?'<button type="button" class="btn alt ev-more" onclick="evMore()">Show more</button>':'')
          :'<div class="res-note">No events in this range.</div>';
        privacyApply(list);
      }
      function evSetRange(v){evRange=parseInt(v,10)||0;evLim=50;evRender();}
      function evSetType(v){evType=v;evLim=50;evRender();}
      function evMore(){evLim+=50;evRender();}

      // Initialize
      refreshIdentityMap(true);
      load();
      updatePrivacyBtn();
      setInterval(() => { if (pageActive('system')) updateBatterySaverStatus(); }, 5000);
      loadBaselineAnomalyConfig();
      loadMeshInterval();
      loadDedupTtl();
      loadSdRepair();
      loadCampaigns();
      setInterval(function(){if(document.hidden)return;fetch('/data-cfg').then(function(r){return r.json();}).then(function(d){nodeTzSet(d);campHdrSet(d.campaign);}).catch(function(e){console.warn('[CAMP] /data-cfg poll failed:',e);});},10000);
      updateAutoEraseStatus();
      loadVibScanConfig();
      refreshPskStatus();
      pollSecureState();
      setInterval(function(){ if (!document.hidden) tick(); }, 5000);
      document.addEventListener('visibilitychange', function(){ if (!document.hidden) tick(); });
      let resultsTick = 0;
      setInterval(() => { if (pageActive('results')) resultsPoll(++resultsTick % 5 === 0); }, 1000);
      setInterval(() => { if (pageActive('results')) refreshPcapList(); }, 5000);
      setInterval(() => { if (!pageActive('system')) return; const a = document.getElementById('diagAge'); if (!a || !window.__lastDiag) return; const s = Math.max(0, Math.round((Date.now() - window.__lastDiag) / 1000)); a.innerText = s < 1 ? 'refreshed just now' : 'refreshed ' + s + 's ago'; }, 1000);
      document.getElementById('detectionMode').dispatchEvent(new Event('change'));

      // ===== Detect tab logic =====
      async function _jt(u){
        try{const r=await fetch(u);if(!r.ok)return '';return await r.text();}
        catch(e){console.warn('detect: fetch text failed', u, e); return '';}
      }
      async function _jj(u){
        try{const r=await fetch(u);return await r.json();}
        catch(e){console.warn('detect: fetch json failed', u, e); return null;}
      }
      let _sessMark=null;
      function _sessBase(path){
        if(!_sessMark||!_sessMark.marked||!_sessMark.logs)return 0;
        return _sessMark.logs[path]||0;
      }
      function _sessLines(s,path){
        if(!s)return [];
        const all=s.split('\n').filter(l=>l.trim());
        const b=_sessBase(path);
        return b>0?all.slice(b):all;
      }
      function _countSess(s,path){return _sessLines(s,path).length}
      const GROUPS={
        dos:[['DEAUTH_FORGE','Deauth Forge',null],['DEAUTH_FLOOD','Deauth Flood',null],
          ['BEACON_FLOOD','Beacon Flood','eviltwin'],['AUTH_FLOOD','Auth Flood',null],
          ['ASSOC_SLEEP','Association Sleep','assoc_sleep'],['SAE_DOS','SAE DoS','sae'],
          ['DEAUTH_AP_TARGETED','Targeted AP Deauth',null]],
        rogue:[['EVILTWIN','Evil Twin','eviltwin'],['OWE_ABUSE','OWE Abuse','owe'],
          [['KARMA_CAND','KARMA_CONFIRMED'],'Karma','karma']],
        recon:[[['PMKID_HARVEST','PMKID_FORGE'],'PMKID Harvest','pmkid'],
          ['PROBE_FLOOD','Probe Flood','probe_flood'],['HSHK','Handshake / KRACK','hshk'],
          ['PWNAGOTCHI','Pwnagotchi','pwna']],
        physical:[['FRAG','FragAttacks','frag'],['TSF','Two-Channel Twin','tsf'],['JAMMING','Wi-Fi Interference','jam'],
          ['JAMMING_BASELINE','Interference Baseline','jam_baseline']],
        mesh:[['MESH_SPOOF_SELF','Self-Spoof','mesh_guard'],['MESH_FLOOD','Channel Flood','mesh_guard']],
        devices:[['RADIO_DETECTED','Meshtastic / MeshCore','meshradio']]      };
      function _grpRows(dets,inc,cfg,nowMs){
        const ago=t=>{if(!t)return '--';const s=Math.floor((nowMs-t)/1000);if(s<1)return 'now';if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m';return Math.floor(s/3600)+'h';};
        let h='<div class="drow-head"><span></span><span>Detector</span><span class="rh-r">Hits</span><span class="rh-r">Last</span><span class="rh-r">On</span></div>';
        dets.forEach(d=>{
          const types=Array.isArray(d[0])?d[0]:[d[0]];
          const hits=inc.filter(x=>x&&types.includes(x.type));
          const cnt=hits.length;
          const last=cnt?Math.max(...hits.map(x=>x.ts||0)):0;
          const key=d[2];
          const on=key?(cfg[key]===true):true;
          const fire=cnt>0;
          const ctrl=key
            ?`<label class="dsw"><input type="checkbox" ${on?'checked':''} onchange="detPostCfg({${key}:this.checked});"><span class="dsw-s"></span></label>`
            :`<span class="don-pill" title="Always on">ON</span>`;
          h+=`<div class="drow${on?' on':''}${fire?' fire':''}">`
            +`<span class="drow-dot"></span>`
            +`<span class="drow-name">${d[1]}</span>`
            +`<span class="drow-hits${fire?' hot':''}">${cnt}</span>`
            +`<span class="drow-last">${ago(last)}</span>`
            +`<span class="drow-ctrl">${ctrl}</span></div>`;
        });
        return h;
      }
      function _dosSyncMode(scan){
        const d=document.getElementById('dos-mode-defend'), s=document.getElementById('dos-mode-scan'),
              t=document.getElementById('dos-mode-desc');
        if(d)d.className=scan?'btn alt':'btn primary';
        if(s)s.className=scan?'btn primary':'btn alt';
        if(t)t.textContent=scan?'Scanning all channels. Clients may disconnect.'
                               :'Watching this node\'s Wi-Fi channel.';
      }
      async function detScanMode(scan){
        _dosSyncMode(scan);
        await detPostCfg({sentinel_scan:scan});
        if(_detCfg)_detCfg.sentinel_scan=scan;
      }
      function _grpChipState(cfg){
        if(typeof DET_GROUPS==='undefined')return;
        for(const g in DET_GROUPS){
          const c=document.getElementById('grpchip-'+g);
          if(c)c.className=DET_GROUPS[g].some(k=>(cfg||{})[k])?'btn primary':'btn alt';
        }
      }
      async function renderDos(){
        let inc=await _jj('/api/incidents.json?limit=200')||[];
        if(_sessMark&&_sessMark.marked&&_sessMark.ms>0)inc=inc.filter(x=>x&&(x.ts||0)>=_sessMark.ms);
        const cfg=_detCfg||{};
        _dosSyncMode(!!cfg.sentinel_scan);
        const nowMs=inc.reduce((m,x)=>Math.max(m,(x&&x.ts)||0),0);
        for(const gid in GROUPS){
          const el=document.getElementById(gid+'-rows');
          if(el)setHtml(el,_grpRows(GROUPS[gid],inc,cfg,nowMs));
        }
        const GLBL={dos:'DoS',rogue:'Rogue AP',recon:'Recon',physical:'Physical',mesh:'Mesh',ble:'BLE',devices:'Mesh Radios'};
        let qv='';
        for(const gid in GROUPS){
          const dets=GROUPS[gid]; let en=0,ht=0;
          dets.forEach(d=>{
            if(d[2]?(cfg[d[2]]===true):true)en++;
            const types=Array.isArray(d[0])?d[0]:[d[0]];
            ht+=inc.filter(x=>x&&types.includes(x.type)).length;
          });
          const hot=ht>0?'border-color:var(--bad,#e55);':'';
          qv+=`<div style="border:1px solid var(--bord);border-radius:6px;padding:6px 8px;${hot}">`
            +`<div style="font-size:11px;color:var(--mut);">${GLBL[gid]||gid}</div>`
            +`<div style="font-size:13px;"><b>${en}/${dets.length}</b> on · <span style="${ht>0?'color:var(--bad,#e55);font-weight:700;':''}">${ht} hit${ht!=1?'s':''}</span></div></div>`;
        }
        const qe=document.getElementById('dctl-quick'); if(qe)setHtml(qe,qv);
        _grpChipState(cfg);
        const setc=(id,types)=>{const e=document.getElementById(id);if(e)e.textContent=inc.filter(x=>x&&types.includes(x.type)).length;};
        setc('d-karma',['KARMA_CAND','KARMA_CONFIRMED']);
        setc('d-authflood',['AUTH_FLOOD']);
        setc('d-beaconflood',['BEACON_FLOOD']);
        setc('d-dauth',['DEAUTH_FLOOD','DEAUTH_FORGE','DEAUTH_AP_TARGETED','PWNAGOTCHI']);
        setc('d-pmkid',['PMKID_HARVEST','PMKID_FORGE','PWNAGOTCHI']);
        setc('d-et',['EVILTWIN']);
        setc('d-sc',['SSID_CONFUSION']);
        setc('d-sae',['SAE_DOS']);
        setc('d-owe',['OWE_ABUSE']);
        setc('d-frag',['FRAG']);
        setc('d-asl',['ASSOC_SLEEP']);
        setc('d-pfl',['PROBE_FLOOD','PROBE_FLOOD_BEHAVE','PROBE_FLOOD_AP']);
        setc('d-tsf',['TSF']);
        setc('d-jam',['JAMMING','JAMMING_BASELINE']);
        setc('d-mgd',['MESH_SPOOF_SELF','MESH_FLOOD']);
        setc('d-mrd',['RADIO_DETECTED']);
        setc('d-rid-ov',['RID']);
        _overviewVisibility(cfg);
      }
      // Hide overview stats whose detector is disabled AND has zero hits.
      // 'always' stats and any stat with a non-zero count stay visible.
      function _overviewVisibility(cfg){
        cfg=cfg||_detCfg||{};
        document.querySelectorAll('#detOverviewCardBody .stat[data-cfg]').forEach(el=>{
          const keys=el.dataset.cfg;
          const ve=el.querySelector('.stat-value');
          const cnt=ve?(parseInt(ve.textContent,10)||0):0;
          const enabled=keys==='always'||keys.split(',').some(k=>cfg[k]===true);
          el.style.display=(enabled||cnt>0)?'':'none';
        });
      }
      async function detectTick(){
        const tab=document.getElementById('page-detect');
        if(!tab||!tab.classList.contains('active'))return;
        const [pm,et,sc,sa,ow,fr,df,q,b,p,rid,rc,sess]=await Promise.all([
          _jt('/api/pmkid.jsonl'),_jt('/api/eviltwin.jsonl'),
          _jt('/api/ssid_confusion.jsonl'),_jt('/api/sae_dos.jsonl'),
          _jt('/api/owe_abuse.jsonl'),_jt('/api/fragattack.jsonl'),
          _jt('/api/deauth_flood.jsonl'),
          _jj('/api/quorum'),_jj('/api/bloom'),_jj('/api/pps'),
          _jj('/api/rid_claims'),_jj('/api/recon'),
          _jj('/api/detect/session')
        ]);
        _sessMark=sess||null;
        const dEl = document.getElementById('d-dauth');
        if (dEl) dEl.textContent = _countSess(df,'/deauth_flood.jsonl');
        document.getElementById('d-pmkid').textContent=_countSess(pm,'/pmkid.jsonl');
        document.getElementById('d-et').textContent=_countSess(et,'/eviltwin.jsonl');
        document.getElementById('d-sc').textContent=_countSess(sc,'/ssid_confusion.jsonl');
        document.getElementById('d-sae').textContent=_countSess(sa,'/sae_dos.jsonl');
        document.getElementById('d-owe').textContent=_countSess(ow,'/owe_abuse.jsonl');
        document.getElementById('d-frag').textContent=_countSess(fr,'/fragattack.jsonl');
        document.getElementById('d-rec').textContent=(rc||[]).length;
        document.getElementById('d-pps').textContent=p?(p.locked?'YES':'no')+' edge='+p.last_edge:'--';
        document.getElementById('d-bl').textContent=b?(b.local_bits_set+' / '+b.capacity_bits):'--';
        document.getElementById('d-bn').textContent=b?(b.neighbor_bits_set+' / '+b.capacity_bits):'--';
        document.getElementById('d-qc').textContent=q?((q.candidates||[]).length):0;
        document.getElementById('d-quorum').textContent=q?JSON.stringify(q,null,2):'--';
        privacyApply(document.getElementById('d-quorum'));
        {const _e=document.getElementById('d-rid');if(_e){_e.textContent=rid?JSON.stringify(rid,null,2):'[]';privacyApply(_e);}}
        detRenderTable('d-recpre',rc||[],[
          {key:'id',label:'TrackId'},{key:'score',label:'Score'},
          {key:'reasons',label:'Reasons'},{key:'ts',label:'Last',get:r=>_agoUp(r.ts)}
        ]);
        {const at=_upAt(Math.max(0,...(rc||[]).filter(r=>r.score>=70).map(r=>r.ts||0)));if(at)detMarkActive('recon',at);}
        {const rl=[[pm,'/pmkid.jsonl'],[et,'/eviltwin.jsonl'],[sc,'/ssid_confusion.jsonl'],[sa,'/sae_dos.jsonl']].flatMap(([s,p])=>_sessLines(s,p)).map(l=>{try{return JSON.parse(l)}catch(_){return {}}});const at=_lastAt(rl);if(at)detMarkActive('rid',at);}
        renderDos();
      }
      async function detectClearAll(){
        if(!await ahConfirm('Erase all Sentinel state?\n\nClears every detection in memory and deletes the detection logs on SD, including incidents.\n\nThis cannot be undone.'))return;
        const r=await fetch('/api/detect/clear_all',{method:'POST'});
        toast(r.ok?'Sentinel state and detection logs erased':'Clear failed', r.ok?'success':'error');
        _sessMark=null;
        _incLastHtml=null;
        detectTick();
        if(typeof loadIncidents==='function')loadIncidents();
        if(typeof refreshSentinelAnalysis==='function')refreshSentinelAnalysis();
      }
      async function detectClearSession(){
        const r=await fetch('/api/detect/clear_session',{method:'POST'});
        if(r.ok){try{_sessMark=await r.json();}catch(e){_sessMark=null;}}
        toast(r.ok?'Session counts cleared (logs kept)':'Clear failed', r.ok?'success':'error');
        _incLastHtml=null;
        detectTick();
        if(typeof loadIncidents==='function')loadIncidents();
        if(typeof refreshSentinelAnalysis==='function')refreshSentinelAnalysis();
      }
      async function pgTick(){
        if(!detTabActive())return;
        const pg=await _jj('/api/probegraph');
        const n=(pg||[]).length;
        {const _e=document.getElementById('pg-n');if(_e)_e.textContent=n;}
        detRenderTable('pg-pre',pg||[],[
          {key:'hash',label:'Hash'},{key:'local',label:'TrackId'},
          {key:'best_rssi',label:'Best RSSI'},{key:'sightings',label:'Sight'},
          {key:'last',label:'Last',get:r=>_agoUp(r.last)}
        ]);
        if(n>0)detMarkActive('probegraph');
      }
      async function pgClear(){await fetch('/api/probegraph/clear',{method:'POST'});pgTick();}
      async function hsTick(){
        if(!detTabActive())return;
        const [r,s]=await Promise.all([_jj('/api/handshakes'),_jj('/api/handshakes/stats')]);
        if(s){
          {const _e=document.getElementById('hs-n');if(_e)_e.textContent=s.count;}
          const ko=document.getElementById('d-hs-krack'); if(ko)ko.textContent=s.krack_events||0;
        }
        const rows=(r||[]).map(x=>Object.assign({mask:['','M1','M2','M3','M4','M1M2','M1M3','M1-3','M4o','M1M4','M2M4','M1-3M4','M3M4','M1M3M4','M2-4','M1-4'][x.seen_mask&15]||x.seen_mask},x));
        detRenderTable('hs-pre',rows,[
          {key:'bssid',label:'BSSID'},{key:'sta',label:'STA'},
          {key:'mask',label:'Msgs'},{key:'complete',label:'Done'},
          {key:'krack_events',label:'KRACK'},{key:'last',label:'Last',get:r=>_agoUp(r.last)}
        ]);
        if(s&&s.krack_events>0)detMarkActive('handshake');
      }
      async function hsClear(){await fetch('/api/handshakes/clear',{method:'POST'});hsTick();}
      async function ahTick(){
        if(!detTabActive())return;
        const h=await _jj('/api/attacker_hunts');
        const n=(h||[]).length;
        {const _e=document.getElementById('ah-n');if(_e)_e.textContent=n;}
        const o=document.getElementById('d-ah-n'); if(o)o.textContent=n;
        detRenderTable('ah-pre',h||[],[
          {key:'mac',label:'MAC'},{key:'type',label:'Type'},
          {key:'started',label:'Started',get:r=>_agoUp(r.started)},
          {key:'last_kick',label:'Last Kick',get:r=>_agoUp(r.last_kick)}
        ]);
        {const at=_lastAt(h||[]);if(at)detMarkActive('hunts',at);}
      }
      async function ahClear(){await fetch('/api/attacker_hunts/clear',{method:'POST'});ahTick();}
      async function ahCooldown(){
        const s=parseInt(document.getElementById('ah-cooldown-in').value,10);
        if(!(s>=1&&s<=3600))return;
        const fd=new FormData();fd.append('ms',String(s*1000));
        await fetch('/api/attacker_hunts/cooldown',{method:'POST',body:fd});ahTick();
      }
      async function devTick(){
        if(!detTabActive())return;
        const [p,m]=await Promise.all([_jj('/api/pwnagotchi'),_jj('/api/meshradio')]);
        const pr=(Array.isArray(p)?p:[]).map(r=>({name:r.snippet,mac:r.bssid,
          last_rssi:r.last_rssi,best_rssi:r.best_rssi,seen:r.observations,lastTxt:_agoUp(r.last)}));
        const mr=(Array.isArray(m)?m:[]).map(r=>({type:r.known?r.type+' (known)':r.type,name:r.name,mac:r.mac,
          last_rssi:r.last_rssi,best_rssi:r.best_rssi,seen:r.seen,lastTxt:_ago(Date.now()-(r.ago_ms||0))}));
        {const _e=document.getElementById('dev-n');if(_e)_e.textContent=mr.length;}
        detRenderTable('dev-pre',mr,[
          {key:'type',label:'Type'},{key:'name',label:'Name'},{key:'mac',label:'MAC'},
          {key:'last_rssi',label:'RSSI'},{key:'best_rssi',label:'Best'},{key:'seen',label:'Seen'},
          {key:'lastTxt',label:'Last'}
        ]);
        detRenderTable('pwna-pre',pr,[
          {key:'name',label:'Name'},{key:'mac',label:'BSSID'},
          {key:'last_rssi',label:'RSSI'},{key:'best_rssi',label:'Best'},{key:'seen',label:'Seen'},
          {key:'lastTxt',label:'Last'}
        ]);
        if(mr.length>0)detMarkActive('devices');
        if(pr.length>0)detMarkActive('recongrp');
      }
      async function devClear(){
        await fetch('/api/meshradio/clear',{method:'POST'});
        devTick();
      }
      async function pwnaClear(){
        await fetch('/api/pwnagotchi/clear',{method:'POST'});
        devTick();
      }
      async function rtcFromBrowser(){
        const fd=new FormData();fd.append('epoch',String(Math.floor(Date.now()/1000)));
        const r=await fetch('/api/time',{method:'POST',body:fd}).catch(()=>null);
        const m=document.getElementById('rtcSetMsg');
        if(m)m.textContent=r?(r.ok?'RTC set':'Failed: '+await r.text()):'Failed';
      }
      async function arTick(){
        if(!detTabActive())return;
        const a=await _jj('/api/attack_response');
        const e=document.getElementById('arPending');
        if(e&&a)e.textContent=a.pending?'yes':'none';
      }
      async function arCancel(){await fetch('/api/attack_response/cancel',{method:'POST'});arTick();}
      async function verboseTick(){
        if(!detTabActive())return;
        const v=await _jj('/api/detect/verbose');
        const e=document.getElementById('d-verbose');
        if(e&&v)e.checked=!!v.verbose;
      }
      async function detVerbose(on){await fetch('/api/detect/verbose/'+(on?'on':'off'),{method:'POST'});verboseTick();}
      async function quorumSet(){
        const t=(document.getElementById('q-type-in').value||'').trim().toUpperCase();
        const n=parseInt(document.getElementById('q-n-in').value,10);
        if(!t||t.length>16||!(n>=1&&n<=10))return;
        const fd=new FormData();fd.append('type',t);fd.append('n',String(n));
        await fetch('/api/quorum/config',{method:'POST',body:fd});
      }
      async function kmTick(){
        if(!detTabActive())return;
        const [s,c]=await Promise.all([_jj('/api/karma/stats'),_jj('/api/karma')]);
        if(s){document.getElementById('km-on').textContent=s.enabled?'YES':'no';
              document.getElementById('km-c').textContent=s.candidates;
              document.getElementById('km-x').textContent=s.confirmed;}
        detRenderTable('km-pre',c||[],[
          {key:'bssid',label:'BSSID'},{key:'distinct_ssids',label:'SSIDs'},
          {key:'bait_emitted',label:'Bait'},{key:'confirmed',label:'Confirmed'},
          {key:'last_ssid',label:'Last SSID'},{key:'last',label:'Last',get:r=>_agoUp(r.last)}
        ]);
        {const at=_lastAt(c||[],null,x=>x.confirmed);if(at)detMarkActive('karma',at);}
      }
      async function kmToggle(on){const fd=new FormData();fd.append('on',on);await fetch('/api/karma/enable',{method:'POST',body:fd});kmTick();}
      async function kmClear(){await fetch('/api/karma/clear',{method:'POST'});kmTick();}
      async function tsfTick(){
        if(!detTabActive())return;
        const t=await _jj('/api/tsf_skew');
        {const _e=document.getElementById('tsf-n');if(_e)_e.textContent=(t||[]).length;}
        detRenderTable('tsf-pre',t||[],[
          {key:'bssid',label:'BSSID'},{key:'ssid',label:'SSID'},
          {key:'chan_a',label:'Ch A'},{key:'chan_b',label:'Ch B'},
          {key:'last',label:'Last',get:r=>_agoUp(r.last)}
        ]);
      }
      async function tsfClear(){await fetch('/api/tsf_skew/clear',{method:'POST'});tsfTick();}
      async function jammingTick(){
        if(!detTabActive())return;
        const a=await _jsonl('/api/jamming.jsonl');
        document.getElementById('jam-n').textContent=a.length;
        _renderJsonl('jam-pre',a,['ts','ch','reason','rule','nf','nf_base','frames']);
        {const at=_lastAt(a,'/jamming.jsonl');if(at)detMarkActive('jamming',at);}
      }
      async function jamClear(){await fetch('/api/jamming/clear',{method:'POST'});jammingTick();}
      async function meshGuardTick(){
        if(!detTabActive())return;
        const a=await _jsonl('/api/meshguard.jsonl');
        document.getElementById('mgd-n').textContent=a.length;
        _renderJsonl('mgd-pre',a,['ts','evt']);
        {const at=_lastAt(a,'/meshguard.jsonl');if(at)detMarkActive('meshguard',at);}
      }
      async function mgdClear(){await fetch('/api/meshguard/clear',{method:'POST'});meshGuardTick();}
      async function tofTick(){
        if(!detTabActive())return;
        const t=await _jj('/api/tof');
        {const _e=document.getElementById('tof-n');if(_e)_e.textContent=(t||[]).length;}
        detRenderTable('tof-pre',t||[],[
          {key:'node',label:'Node'},{key:'last_rtt_us',label:'Last RTT us'},
          {key:'best_rtt_us',label:'Best us'},{key:'avg_rtt_us',label:'Avg us'},
          {key:'samples',label:'N'},{key:'last',label:'Last',get:r=>_agoUp(r.last)}
        ]);
      }
      async function tofPing(){
        const tgt=document.getElementById('tof-target-in').value||'*';
        const fd=new FormData();fd.append('target',tgt);
        await fetch('/api/tof/ping',{method:'POST',body:fd});tofTick();
      }
      async function tofClear(){await fetch('/api/tof/clear',{method:'POST'});tofTick();}
      const _detLastActivity={};
      let _detSev='all';
      function detApplyFilters(){
        const q=(document.getElementById('det-filter').value||'').toLowerCase().trim();
        document.querySelectorAll('#page-detect .card').forEach(c=>{
          const h=c.querySelector('.card-header h3');
          const t=h?h.textContent.toLowerCase():'';
          const sev=c.dataset.sev||'';
          const key=c.dataset.key||'';
          let show=true;
          if(q && !t.includes(q)) show=false;
          if(_detSev==='crit'&&sev!=='crit') show=false;
          else if(_detSev==='high'&&!(sev==='crit'||sev==='high')) show=false;
          else if(_detSev==='med'&&!(sev==='crit'||sev==='high'||sev==='med')) show=false;
          else if(_detSev==='info'&&sev!=='info') show=false;
          else if(_detSev==='firing'&&!_detLastActivity[key]) show=false;
          c.classList.toggle('hidden', !show);
        });
        detSortByActivity();
      }
      function detSortByActivity(){
        const parent=document.getElementById('page-detect');
        if(!parent)return;
        const cards=[...parent.querySelectorAll('.card[data-key]')];
        cards.sort((a,b)=>{
          const aa=_detLastActivity[a.dataset.key]||0;
          const bb=_detLastActivity[b.dataset.key]||0;
          return bb-aa;
        });
        cards.forEach(c=>parent.appendChild(c));
      }
      const _detPageLoadMs = Date.now();

      let _sentToggleBusy=false;
      async function sentinelToggleHdr(){
        if(_sentToggleBusy) return;
        _sentToggleBusy=true;
        try {
          const sr = await fetch('/api/sentinel/status',{cache:'no-store'});
          if (!sr.ok) return;
          const s = await sr.json();
          const url = s.enabled ? '/api/sentinel/stop' : '/api/sentinel/start';
          const rr = await fetch(url, {method:'POST',cache:'no-store'});
          if (!rr.ok) toast('Sentinel toggle failed: ' + await rr.text(), 'error');
          await new Promise(r=>setTimeout(r,500));
          await sentinelHdrRefresh();
          if (typeof sentinelRefresh==='function') await sentinelRefresh();
        } catch (err) {
          console.warn('sentinelToggleHdr failed', err);
        } finally { _sentToggleBusy=false; }
      }
      async function sentinelHdrRefresh(){
        try {
          const r = await fetch('/api/sentinel/status',{cache:'no-store'});
          if (!r.ok) return;
          const s = await r.json();
          const el = document.getElementById('sentStatusHdr');
          if (!el) return;
          el.classList.toggle('sent-paused', !!(s.enabled && s.scanning));
          el.classList.toggle('sent-on', !!(s.enabled && !s.scanning && s.running));
          if (!s.enabled) {
            el.style.display = 'none';
          } else if (s.scanning) {
            el.style.display = '';
            el.textContent = 'SENTINEL PAUSED';
          } else if (s.running) {
            el.style.display = '';
            el.textContent = 'SENTINEL ON';
          } else {
            el.style.display = '';
            el.textContent = 'SENTINEL IDLE';
          }
        } catch (err) {
          console.warn('sentinelHdrRefresh failed', err);
        }
      }
      async function sentinelSetBoot(on){
        try{
          await fetch('/api/sentinel/boot',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'on='+(on?1:0)});
          toast(on?'Sentinel starts on boot.':'Sentinel stays off on boot.');
        }catch(err){ console.warn('sentinelSetBoot failed', err); toast('Boot setting failed.','warning'); }
      }
      async function sentinelBootRefresh(){
        try{
          const r=await fetch('/api/sentinel/boot',{cache:'no-store'});
          if(r.ok){const j=await r.json();const c=document.getElementById('sentBootChk');if(c)c.checked=!!j.boot;}
        }catch(err){ console.warn('sentinelBootRefresh failed', err); }
      }
      setInterval(()=>{ if(!document.hidden) sentinelHdrRefresh(); }, 4000);
      setTimeout(sentinelHdrRefresh, 700);
      setTimeout(sentinelBootRefresh, 800);
      function detMarkActive(key,at){
        _detLastActivity[key]=at||Date.now();
        if (Date.now() - _detPageLoadMs < 10000) return;
        const card=document.querySelector('#page-detect .card[data-key="'+key+'"]');
        if(card){const sev=card.dataset.sev||'';if(sev==='crit'||sev==='high')detPushAlert(key,card,at);}
      }

      const VERIFIED_DETECTORS = new Set(['events','sentinel','overview','mesh','pmkid','eviltwin']);
      const DETECTOR_TOGGLE_KEYS = {
        'pmkid':'pmkid','eviltwin':'eviltwin','ssidconf':'ssid_confusion','saedos':'sae',
        'oweabuse':'owe','frag':'frag','karma':'karma',
        'tsf':'tsf','jamming':'jam','meshguard':'mesh_guard',
        'blemal':'ble_malformed',
        'rid':'rid_spoof','probeflood':'probe_flood','assocsleep':'assoc_sleep',
        'pmkidforge':'pmkid','beaconforge':'eviltwin','eapolbait':'pmkid',
        'handshake':'hshk','krack':'hshk','hunts':'attacker_trilat'
      };
      let _detToggleState = {};
      async function detRefreshToggleState(){
        try {
          const r = await fetch('/api/detect/config');
          if (!r.ok) return;
          _detToggleState = await r.json();
          detApplyStatusPills();
        } catch (fetchErr) {
          console.warn('detRefreshToggleState failed', fetchErr);
        }
      }
      function detApplyStatusPills(){
        document.querySelectorAll('#page-detect .card[data-key] .dpill').forEach(p=>p.remove());
      }
      setInterval(() => { if (pageActive('detect')) detRefreshToggleState(); }, 10000);
      setTimeout(detRefreshToggleState, 600);
      const _detAlerts=[];
      function detPushAlert(key,card,at){
        const title=card.querySelector('.card-header h3');
        let txt=key;
        if(title){
          const clone=title.cloneNode(true);
          clone.querySelectorAll('.sev,.num,.dpill').forEach(n=>n.remove());
          txt=clone.textContent.replace(/\\s+/g,' ').trim();
          if(!txt)txt=key;
        }
        const toggleKey=DETECTOR_TOGGLE_KEYS[key];
        if(toggleKey){
          if(!_detToggleState || Object.keys(_detToggleState).length===0)return;
          if(_detToggleState[toggleKey]!==true)return;
        }
        const sev=card.dataset.sev||'med';
        const exists=_detAlerts.find(a=>a.key===key);
        if(exists){exists.ts=at||Date.now();return;}
        _detAlerts.unshift({key,txt,sev,what:card.dataset.alert||'',ts:at||Date.now()});
        while(_detAlerts.length>5)_detAlerts.pop();
        detRenderBanner();
      }
      function detRenderBanner(){
        const b=document.getElementById('det-banner');const bd=document.getElementById('det-banner-body');
        if(!b||!bd)return;
        if(_detAlerts.length===0){b.classList.remove('show');bd.innerHTML='';return;}
        const now=Date.now();
        const fresh=_detAlerts.filter(a=>now-a.ts<300000).slice(0,3);
        if(fresh.length===0){b.classList.remove('show');return;}
        b.classList.add('show');
        setHtml(bd, fresh.map(a => {
          const secs = Math.floor((now - a.ts) / 1000);
          const when = secs < 60 ? `${secs}s ago` : `${Math.floor(secs / 60)}m ago`;
          const escapedKey = a.key.replace(/'/g, "\\'");
          
          return `<div class="bn-row" onclick="detJump('${escapedKey}')">` +
          `<span class="sev ${a.sev}">${a.sev}</span>` +
          `<span class="bn-msg">${a.txt}<span class="bn-when">${when}</span></span>` +
          (a.what?infoI(a.what):'') +
          `<span class="bn-go">View</span></div>`;
        }).join(''));
      }
      setInterval(()=>{ if(pageActive('detect')) detRenderBanner(); },5000);

      const DETECTOR_TAB_MAP = {
        'listen':'overview','overview':'overview','latest':'overview',
        'detgroups':'detectors','dos':'detectors','rogue':'detectors','recongrp':'detectors',
        'physical':'detectors','mesh':'detectors',
        'response':'response',
        'meshcfg':'mesh','meshdef':'mesh',
        'apclients':'activity','meshcmd':'activity','meshradios':'activity',
        'events':'incidents','analysis':'incidents'
      };
      const DET_SECTIONS=['overview','detectors','response','mesh','activity','incidents'];

      function _detCardTab(c){
        return DETECTOR_TAB_MAP[c.dataset.key||'']||'detectors';
      }
      function detSetTab(tab){
        document.querySelectorAll('#det-tabs button.dtab').forEach(b=>{
          b.classList.toggle('active', b.dataset.dtab===tab);
        });
        document.querySelectorAll('#page-detect .card').forEach(c=>{
          c.classList.toggle('dtab-hidden', _detCardTab(c)!==tab);
        });
        document.querySelectorAll('[data-dtab-target]').forEach(el=>{
          const allowed=el.dataset.dtabTarget.split(',');
          el.classList.toggle('dtab-hidden', !allowed.includes(tab));
        });
        if(tab==='incidents'&&typeof loadSentinelAnalysis==='function') setTimeout(loadSentinelAnalysis,40);
        if (window.localStorage) {
          try {
            localStorage.setItem('detTab', tab);
          } catch (storageErr) {
            console.warn('detSetTab: localStorage write failed (private mode?)', storageErr);
          }
        }
      }
      function detTabRestore(){
        let saved = 'overview';
        if (window.localStorage) {
          try {
            saved = localStorage.getItem('detTab') || 'overview';
          } catch (storageErr) {
            console.warn('detSetTab: localStorage read failed (private mode?)', storageErr);
          }
        }
        if (!DET_SECTIONS.includes(saved)) saved = 'overview';
        setTimeout(()=>detSetTab(saved), 50);
      }
      detTabRestore();

      function detJump(key){
        const card=document.querySelector('#page-detect .card[data-key="'+key+'"]');
        if(!card)return;
        detSetTab(_detCardTab(card));
        const body=card.querySelector('.card-body');
        if(body&&body.classList.contains('collapsed')){
          const id=card.querySelector('.card-header').getAttribute('onclick');
          if(id){const m=id.match(/toggleCollapse\(['"]([^'"]+)['"]\)/);if(m)toggleCollapse(m[1]);}
        }
        const hdr=document.querySelector('.header');
        window.scrollTo({top:card.getBoundingClientRect().top+window.scrollY-(hdr?hdr.offsetHeight:0)-8,behavior:'smooth'});
      }
      document.querySelectorAll('#det-chips .det-chip').forEach(c=>{
        c.addEventListener('click',()=>{
          _detSev=c.dataset.sev;
          document.querySelectorAll('#det-chips .det-chip').forEach(x=>x.classList.remove('firing'));
          c.classList.add('firing');
          detApplyFilters();
        });
      });
        function detRenderTable(elId, rows, cols) {
          const el = document.getElementById(elId);
          if (!el) return;
          
          if (!rows || rows.length === 0) {
            setHtml(el, '<table class="dt"><tr><td class="empty">(none)</td></tr></table>');
            return;
          }
          
          const thead = cols
          .map((c, i) => `<th onclick="detTableSort('${elId}', ${i})">${c.label}</th>`)
          .join('');
          
          const tbody = rows
          .map(r => {
            const tds = cols
            .map(c => {
              const v = c.get ? c.get(r) : r[c.key];
              const val = v === undefined || v === null ? '-' : v;
              const escaped = String(val).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
              const k = c.key || '';
              const ident = (k === 'ssid' || k === 'last_ssid') ? ` data-ssid="${escaped}"` : '';
              return `<td title="${escaped}"${ident}>${escaped}</td>`;
            })
            .join('');
            return `<tr>${tds}</tr>`;
          })
          .join('');
          
          setHtml(el, `<table class="dt"><thead><tr>${thead}</tr></thead><tbody>${tbody}</tbody></table>`);
          privacyApply(el);
          el._detRows = rows;
          el._detCols = cols;
        }
        function detTableSort(id,colIdx){
        const el=document.getElementById(id);if(!el||!el._detRows)return;
        const c=el._detCols[colIdx];const k=c.key;
        const prev=el._detSortK===k?el._detSortAsc:false;
        el._detSortK=k;el._detSortAsc=!prev;
        el._detRows.sort((a,b)=>{
          const av=c.get?c.get(a):a[k],bv=c.get?c.get(b):b[k];
          if(av<bv)return prev?1:-1;if(av>bv)return prev?-1:1;return 0;
        });
        detRenderTable(id,el._detRows,el._detCols);
      }
      function _ago(ms){
        if(!ms)return '-';
        const s=Math.floor((Date.now()-ms)/1000);
        if(s<60)return s+'s';
        if(s<3600)return Math.floor(s/60)+'m';
        return Math.floor(s/3600)+'h';
      }
      let _nodeUp=null;
      function _agoUp(ms){
        if(!ms||!_nodeUp)return '-';
        return _ago(Date.now()-((_nodeUp.ms+(Date.now()-_nodeUp.at))-ms));
      }
      function _upAt(ms){
        if(!ms||!_nodeUp)return 0;
        const age=(_nodeUp.ms+(Date.now()-_nodeUp.at))-ms;
        return age<0?0:Date.now()-age;
      }
      function _lastAt(rows,path,keep){
        const b=path?_sessBase(path):0;
        let s=b>0?rows.slice(b):rows;
        if(keep)s=s.filter(keep);
        return _upAt(s.reduce((m,r)=>Math.max(m,r.ts||r.last||r.last_kick||0),0));
      }
      const DET_FEATURES_LOCAL=[
        ['pmkid','PMKID Harvest'],['eviltwin','Evil Twin / Beacon Forgery'],['ssid_confusion','SSID Confusion'],
        ['sae','SAE DoS'],['owe','OWE Abuse'],['frag','FragAttacks'],
        ['hshk','Handshake / KRACK'],
        ['tsf','Two-Channel Twin'],['jam','Wi-Fi Interference'],['mesh_guard','Mesh Disruption'],
        ['ble_malformed','Malformed BLE'],
        ['rid_spoof','Remote ID Spoofing'],
        ['bloom_gossip','Baseline Sharing'],['attacker_trilat','Attacker Triangulation'],
        ['karma','Karma'],
        ['probe_flood','Probe Flood'],['assoc_sleep','Association Sleep']
      ];
      const DET_FEATURES_MESH=[
        ['mesh_deauth','Deauth'],['mesh_beacon','Beacon Flood'],
        ['mesh_auth','Auth Flood'],['mesh_assoc_sleep','Association Sleep'],
        ['mesh_sae','SAE DoS'],['mesh_eviltwin','Evil Twin'],
        ['mesh_owe','OWE Abuse'],['mesh_karma','Karma'],
        ['mesh_pmkid','PMKID Harvest'],['mesh_probe_flood','Probe Flood'],
        ['mesh_hshk','Handshake / KRACK'],['mesh_frag','FragAttacks'],
        ['mesh_tsf','Two-Channel Twin'],['mesh_jam','Wi-Fi Interference'],
        ['mesh_guard','Mesh Disruption'],['mesh_meshradio','LoRa Mesh Radios']
      ];
      const DET_THRESHOLDS=[
        ['pmkid_window','PMKID Window (ms)',1000,60000],
        ['pmkid_min_bssids','PMKID Min BSSIDs',2,10],
        ['sae_window','SAE Window (ms)',1000,60000],
        ['sae_unmatched_thresh','SAE Unmatched',3,50],
        ['probe_single_thresh','Probe Flood: probes from one MAC per 5 s',10,500],
        ['probe_rand_total','Probe Flood: randomized probes per 5 s',10,1000],
        ['probe_rand_distinct','Probe Flood: randomized MACs per 5 s',5,500],
        ['jam_nf_db','Wi-Fi Interference: noise rise (dB)',3,30],
        ['hunt_cooldown_ms','Hunt Cooldown (ms)',5000,600000]
      ];
      let _detCfg=null;
      function detRenderConfig(){
        if(!_detCfg)return;
        // Tool-fingerprint detectors (tool/tool byte/behavior matches) split out
        // for clarity. Re-classifying probe_flood + assoc_sleep here.
        const toolKeys=['probe_flood','assoc_sleep'];
        function rowMesh(k,label){
          const on=_detCfg[k]===true;
          return `<label class="mc-item"><span class="dsw"><input type="checkbox" data-cfg="${k}" ${on?'checked':''}><span class="dsw-s"></span></span>${label}</label>`;
        }
        const meshEl=document.getElementById('cfg-mesh');
        if(meshEl)meshEl.innerHTML=DET_FEATURES_MESH.map(p=>rowMesh(p[0],p[1])).join('');
        const threshEl=document.getElementById('cfg-thresh');
        if(threshEl){
          let threshHtml='';
          DET_THRESHOLDS.forEach(t=>{
            const v=_detCfg[t[0]]||t[2];
            threshHtml+=`<div><label>${t[1]}</label>
              <input type="number" data-thr="${t[0]}" value="${v}" min="${t[2]}" max="${t[3]}" style="width:100%" aria-label="${t[1]}"></div>`;
          });
          threshEl.innerHTML=threshHtml;
        }
        document.querySelectorAll('#cfg-mesh input').forEach(el=>{
          el.addEventListener('change',()=>detPostCfg({[el.dataset.cfg]:el.checked}));
        });
        const at=document.getElementById('cfgAttackerTrilat');
        if(at)at.checked=_detCfg.attacker_trilat===true;
        arLoad();
      }
      const AR_BITS={arPcap:0x02,arDevice:0x04,arProbe:0x08,arDrone:0x10,arPreempt:0x20};
      function arLoad(){
        const m=_detCfg.attack_resp_mask||0;
        for(const id in AR_BITS){
          const el=document.getElementById(id);
          if(el)el.checked=(m&AR_BITS[id])!==0;
        }
        const set=(id,v)=>{const el=document.getElementById(id);if(el&&v)el.value=v;};
        set('arSecTrilat',_detCfg.ar_secs_trilat);
        set('arSecPcap',_detCfg.ar_secs_pcap);
        set('arSecDevice',_detCfg.ar_secs_device);
        set('arSecProbe',_detCfg.ar_secs_probe);
        set('arSecDrone',_detCfg.ar_secs_drone);
        fetch('/pcap/status').then(r=>r.json()).then(d=>{
          document.getElementById('arPcapBudget').value=d.budgetMB;
          document.getElementById('arPcapFloor').value=d.floorMB;
          document.getElementById('arPcapMaxFile').value=d.maxFileMB;
          document.getElementById('arSdFree').textContent=d.sd?(d.freeMB+' MB free'):'no SD';
        }).catch(()=>{});
      }
      function arSave(){
        let m=0;
        for(const id in AR_BITS){
          const el=document.getElementById(id);
          if(el&&el.checked)m|=AR_BITS[id];
        }
        const num=id=>parseInt(document.getElementById(id).value,10)||60;
        detPostCfg({
          attacker_trilat:document.getElementById('cfgAttackerTrilat').checked,
          attack_resp_mask:m,
          ar_secs_trilat:num('arSecTrilat'),
          ar_secs_pcap:num('arSecPcap'),
          ar_secs_device:num('arSecDevice'),
          ar_secs_probe:num('arSecProbe'),
          ar_secs_drone:num('arSecDrone')
        });
      }
      async function arSaveLimits(){
        const fd=new FormData();
        fd.append('budgetMB',document.getElementById('arPcapBudget').value);
        fd.append('floorMB',document.getElementById('arPcapFloor').value);
        fd.append('maxFileMB',document.getElementById('arPcapMaxFile').value);
        const r=await fetch('/pcap/limits',{method:'POST',body:fd});
        toast(await r.text(),r.ok?'success':'error');
      }
      async function detPostCfg(patch){
        Object.assign(_detCfg||(_detCfg={}),patch);
        if(typeof renderDos==='function')renderDos();
        await fetch('/api/detect/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(patch)});
      }
      // Threat-scenario groups. Keys map to existing detector toggles.
      // ssid_confusion intentionally excluded: CVE-2023-52424 is a client-side
      // supplicant flaw, not observable from an AP-side sniffer (see docs/detector-verification.md).
      // bloom_gossip + attacker_trilat are infra/response actions, not detectors -> excluded from groups.
      // NOTE: deauth detection is unconditional (no toggle); WPS/WPA3/evil_portal detectors
      // are staged and will get their own toggle keys during the detector build.
      const DET_GROUPS={
        dos:      ['sae','assoc_sleep'],
        rogue_ap: ['eviltwin','owe','karma'],
        recon:    ['pmkid','probe_flood','hshk','pwna'],
        physical: ['frag','tsf','jam','jam_baseline'],
        mesh:     ['mesh_guard'],
        devices:  ['meshradio'],
        ble:      ['ble_malformed']
      };
      const DET_ALL_LOCAL=[...new Set(Object.keys(DET_GROUPS).filter(g=>g!=='ble').flatMap(g=>DET_GROUPS[g]))];
      const DET_ALL_MESH=['mesh_deauth','mesh_beacon','mesh_auth','mesh_assoc_sleep',
        'mesh_sae','mesh_eviltwin','mesh_owe','mesh_karma','mesh_pmkid',
        'mesh_probe_flood','mesh_hshk','mesh_frag','mesh_tsf','mesh_jam','mesh_guard','mesh_meshradio'];
      // Turn a single threat group on or off (members only; leaves other detectors untouched).
      async function detGroupToggle(group){
        const members=DET_GROUPS[group]; if(!members) return;
        const cfg=_detCfg||{};
        const anyOn=members.some(k=>cfg[k]);
        await detGroup(group, !anyOn);
      }
      async function detGroup(group,on){
        const members=DET_GROUPS[group]; if(!members) return;
        const patch={}; members.forEach(k=>patch[k]=!!on);
        await detPostCfg(patch); await detLoadCfg();
      }
      async function detPreset(name){
        let patch={};
        if(name==='all-on'){DET_ALL_LOCAL.forEach(k=>patch[k]=true);DET_ALL_MESH.forEach(k=>patch[k]=true);}
        else if(name==='all-off'){DET_ALL_LOCAL.forEach(k=>patch[k]=false);DET_ALL_MESH.forEach(k=>patch[k]=false);}
        else if(name==='quiet'){patch={frag:false,tsf:false,mesh_frag:false,mesh_hshk:false};}
        else if(name==='mesh-silent'){DET_ALL_MESH.forEach(k=>patch[k]=false);}
        else if(name==='mesh-all'){DET_ALL_MESH.forEach(k=>patch[k]=true);}
        await detPostCfg(patch);
        await detLoadCfg();
      }
      function detSaveThresh(){
        const patch={};
        document.querySelectorAll('input[data-thr]').forEach(el=>{
          const v=parseInt(el.value,10);
          if(!isNaN(v))patch[el.dataset.thr]=v;
        });
        detPostCfg(patch);
      }
      async function detLoadCfg(){
        _detCfg=await _jj('/api/detect/config');
        detRenderConfig();
        if(typeof renderDos==='function')renderDos();
        const db=document.getElementById('snBadgeDet');
        if(db&&_detCfg)db.textContent=DET_ALL_LOCAL.filter(k=>_detCfg[k]===true).length+' / '+DET_ALL_LOCAL.length;
      }
      async function detHealthTick(){
        const tab=document.getElementById('page-detect');
        if(!tab||!tab.classList.contains('active'))return;
        const h=await _jj('/api/detect/health');
        if(!h)return;
        if(typeof h.uptime_ms==='number')_nodeUp={ms:h.uptime_ms,at:Date.now()};
        document.getElementById('d-heap').textContent=Math.round(h.heap_free/1024)+'K (min '+Math.round(h.heap_min/1024)+'K)';
        document.getElementById('d-drops').textContent='wifi:'+h.drops.wifi+' ble:'+h.drops.ble;
        document.getElementById('d-mgated').textContent=h.drops.mesh_gated;
      }
      function detTabActive(){
        const tab=document.getElementById('page-detect');
        return tab&&tab.classList.contains('active');
      }
      async function apClientsTick(){
        try{
          const r=await fetch('/api/apclients.json'); if(!r.ok)return;
          const a=await r.json(); const el=document.getElementById('apClientsArea'); if(!el)return;
          if(!a.length){setHtml(el,'<div style="color:var(--mut);font-size:12px;">No clients yet.</div>');return;}
          const ago=ms=>ms<60000?Math.round(ms/1000)+'s':Math.round(ms/60000)+'m';
          setHtml(el,'<table class="dt"><thead><tr><th>Client MAC</th><th>Assoc #</th><th>First</th><th>Last</th></tr></thead><tbody>'
            +a.map(c=>`<tr><td style="color:var(--acc);">${c.mac}</td><td>${c.assoc}</td><td>${ago(c.first_ms_ago)} ago</td><td>${ago(c.last_ms_ago)} ago</td></tr>`).join('')
            +'</tbody></table>');
          privacyApply(el);
        }catch(e){console.warn('apClientsTick',e);}
      }
      async function meshCmdTick(){
        if(!detTabActive())return;
        const a=await _jsonl('/api/mesh_cmd.jsonl');
        const el=document.getElementById('meshCmdArea'); if(!el)return;
        if(!a.length){setHtml(el,'<div style="color:var(--mut);font-size:12px;">No commands logged.</div>');return;}
        const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
        const when=r=>{if(r.epoch&&r.epoch>946684800)return nodeTime(r.epoch).substring(5);return Math.round((r.ts||0)/1000)+'s up';};
        setHtml(el,'<table class="dt"><thead><tr><th>Time</th><th>Radio</th><th>Command</th></tr></thead><tbody>'
          +a.slice(-100).reverse().map(r=>`<tr><td>${esc(when(r))}</td><td style="color:var(--acc);">${esc(r.src)}</td><td>${esc(r.cmd)}</td></tr>`).join('')
          +'</tbody></table>');
        privacyApply(el);
      }
      async function meshCmdClear(){
        if(!await ahConfirm('Clear all logged mesh commands?'))return;
        await fetch('/api/mesh_cmd',{method:'DELETE'});
        meshCmdTick();
      }
      function detAllTicks(){
        if(!detTabActive())return;
        detectTick();pgTick();hsTick();
        ahTick();kmTick();tsfTick();tofTick();devTick();verboseTick();arTick();detHealthTick();
        bfTick();pfTick();ebTick();pflTick();asTick();jammingTick();meshGuardTick();apClientsTick();meshCmdTick();
      }
      async function _jsonl(path){
        try{const r=await fetch(path);if(!r.ok)return [];const t=await r.text();
          return t.split('\n').filter(x=>x.trim()).map(x=>{try{return JSON.parse(x)}catch(_){return null}}).filter(x=>x);}
        catch(_){return []}
      }
      function _renderJsonl(elId,arr,cols){
        const el=document.getElementById(elId);if(!el)return;
        if(arr.length===0){el.textContent='--';return;}
        const rows=arr.slice(-50).reverse().map(r=>cols.map(c=>{const v=r[c];return v===undefined?'':String(v)}).join(' | '));
        el.textContent=cols.join(' | ')+'\n'+rows.join('\n');
        privacyApply(el);
      }
      async function bfTick(){if(!detTabActive())return;
        const a=await _jsonl('/api/eviltwin.jsonl');
        const forge=a.filter(r=>r.reason&&r.reason.indexOf('FORGE_')===0);
        document.getElementById('bf-n').textContent=forge.length;
        _renderJsonl('bf-pre',forge,['ts','bssid','ssid','reason','rssi','ch']);
        {const at=_lastAt(a,'/eviltwin.jsonl',r=>r.reason&&r.reason.indexOf('FORGE_')===0);if(at)detMarkActive('bcnforge',at);}
      }
      async function bfClear(){await fetch('/api/eviltwin/clear',{method:'POST'});bfTick();}
      async function pfTick(){if(!detTabActive())return;
        const a=await _jsonl('/api/pmkid_forge.jsonl');
        document.getElementById('pf-n').textContent=a.length;
        _renderJsonl('pf-pre',a,['ts','src','sta','keyinfo','rssi','ch']);
        {const at=_lastAt(a,'/pmkid_forge.jsonl');if(at)detMarkActive('pmkidforge',at);}
      }
      async function pfClear(){await fetch('/api/pmkid_forge/clear',{method:'POST'});pfTick();}
      async function ebTick(){if(!detTabActive())return;
        const a=await _jsonl('/api/eapol_bait.jsonl');
        document.getElementById('eb-n').textContent=a.length;
        _renderJsonl('eb-pre',a,['ts','src','sta','deauth_count','latency_ms','confidence','rssi']);
        {const at=_lastAt(a,'/eapol_bait.jsonl');if(at)detMarkActive('eapolbait',at);}
      }
      async function ebClear(){await fetch('/api/eapol_bait/clear',{method:'POST'});ebTick();}
      async function pflTick(){if(!detTabActive())return;
        const a=await _jsonl('/api/probe_flood.jsonl');
        document.getElementById('pfl-n').textContent=a.length;
        _renderJsonl('pfl-pre',a,['ts','ssid','hits','distinct_src','rssi','reason']);
        {const at=_lastAt(a,'/probe_flood.jsonl');if(at)detMarkActive('probeflood',at);}
      }
      async function pflClear(){await fetch('/api/probe_flood/clear',{method:'POST'});pflTick();}
      async function asTick(){if(!detTabActive())return;
        const a=await _jsonl('/api/assoc_sleep.jsonl');
        document.getElementById('as-n').textContent=a.length;
        _renderJsonl('as-pre',a,['ts','bssid','distinct_src','rssi','ch']);
        {const at=_lastAt(a,'/assoc_sleep.jsonl');if(at)detMarkActive('assocsleep',at);}
      }
      async function asClear(){await fetch('/api/assoc_sleep/clear',{method:'POST'});asTick();}
      async function detectClearRecon(){await fetch('/api/recon/clear',{method:'POST'});detectTick()}
      detLoadCfg();
      setInterval(()=>{ if(pageActive('detect')) detAllTicks(); },5000);
      detAllTicks();
    </script>
  </body>
</html>
)HTML";
