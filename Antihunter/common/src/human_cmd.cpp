// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "human_cmd.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <initializer_list>
#include <vector>

namespace humancmd {
namespace {

using Toks = std::vector<std::string>;

std::string lower(const std::string &s) {
    std::string r = s;
    for (auto &c : r) c = (char)tolower((unsigned char)c);
    return r;
}

std::string upper(const std::string &s) {
    std::string r = s;
    for (auto &c : r) c = (char)toupper((unsigned char)c);
    return r;
}

Toks split(const std::string &s) {
    Toks t;
    std::string cur;
    for (char c : s) {
        if (c == ' ' || c == '\t') {
            if (!cur.empty()) t.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    if (!cur.empty()) t.push_back(cur);
    return t;
}

std::string join(const Toks &t, size_t from, const char *sep) {
    std::string r;
    for (size_t i = from; i < t.size(); i++) {
        if (i > from) r += sep;
        r += t[i];
    }
    return r;
}

bool allDigits(const std::string &s) {
    if (s.empty()) return false;
    for (char c : s)
        if (!isdigit((unsigned char)c)) return false;
    return true;
}

bool isNumber(const std::string &s) {
    if (s.empty()) return false;
    char *end = nullptr;
    strtod(s.c_str(), &end);
    return end != s.c_str() && *end == '\0';
}

std::string num(long v) {
    char b[24];
    snprintf(b, sizeof(b), "%ld", v);
    return b;
}

int radioOf(const std::string &w) {
    if (w == "wifi" || w == "wi-fi") return 0;
    if (w == "ble" || w == "bluetooth") return 1;
    if (w == "both") return 2;
    return -1;
}

bool durOf(const std::string &w, long &secs, bool &forever) {
    if (w == "forever") {
        forever = true;
        secs = 0;
        return true;
    }
    if (w.empty() || !isdigit((unsigned char)w[0])) return false;
    size_t i = 0;
    long v = 0;
    while (i < w.size() && isdigit((unsigned char)w[i])) {
        v = v * 10 + (w[i] - '0');
        if (v > 100000000L) return false;
        i++;
    }
    const std::string u = w.substr(i);
    long mul;
    if (u.empty() || u == "s" || u == "sec" || u == "secs") mul = 1;
    else if (u == "m" || u == "min" || u == "mins") mul = 60;
    else if (u == "h" || u == "hr" || u == "hrs") mul = 3600;
    else if (u == "d" || u == "day" || u == "days") mul = 86400;
    else return false;
    secs = v * mul;
    forever = false;
    return true;
}

bool chansOf(const std::string &w, std::string &out) {
    if (w.empty() || !isdigit((unsigned char)w[0])) return false;
    std::string r;
    for (char c : w) {
        if (isdigit((unsigned char)c) || c == ',') r += c;
        else if (c == '-') r += "..";
        else if (c == '.') r += '.';
        else return false;
    }
    out = r;
    return true;
}

int onOff(const std::string &w) {
    if (w == "on" || w == "yes" || w == "true" || w == "1") return 1;
    if (w == "off" || w == "no" || w == "false" || w == "0") return 0;
    return -1;
}

struct Opts {
    int radio = -1;
    long secs = -1;
    bool forever = false;
    std::string ch;
    Toks words;
    bool bad = false;
};

Opts parseOpts(const Toks &t) {
    Opts o;
    for (size_t i = 0; i < t.size(); i++) {
        const std::string w = lower(t[i]);
        if (w == "for") continue;
        const int r = radioOf(w);
        if (r >= 0) {
            o.radio = r;
            continue;
        }
        long s;
        bool f;
        if (durOf(w, s, f)) {
            o.secs = s;
            o.forever = f;
            continue;
        }
        if (w == "ch" || w == "channel" || w == "channels") {
            if (i + 1 >= t.size() || !chansOf(lower(t[i + 1]), o.ch)) o.bad = true;
            i++;
            continue;
        }
        if (w.size() > 2 && w.compare(0, 2, "ch") == 0 && chansOf(w.substr(2), o.ch)) continue;
        o.words.push_back(w);
    }
    return o;
}

bool onlyWords(const Opts &o, std::initializer_list<const char *> allowed) {
    for (const auto &w : o.words) {
        bool ok = false;
        for (const char *a : allowed)
            if (w == a) ok = true;
        if (!ok) return false;
    }
    return !o.bad;
}

bool hasWord(const Opts &o, const char *a, const char *b) {
    for (const auto &w : o.words)
        if (w == a || w == b) return true;
    return false;
}

long secsOr(const Opts &o, long def) { return o.forever ? 0 : (o.secs >= 0 ? o.secs : def); }

bool scanStart(const Toks &t, std::string &out) {
    Opts o = parseOpts(t);
    if (!onlyWords(o, {})) return false;
    out = "SCAN_START:" + num(o.radio >= 0 ? o.radio : 2) + ":" + num(secsOr(o, 300)) + ":" + o.ch;
    if (o.forever) out += o.ch.empty() ? "FOREVER" : ":FOREVER";
    return true;
}

bool deviceScan(const Toks &t, std::string &out) {
    Opts o = parseOpts(t);
    if (!onlyWords(o, {"probes", "probe"})) return false;
    out = "DEVICE_SCAN_START:" + num(o.radio >= 0 ? o.radio : 2) + ":" + num(secsOr(o, 60));
    if (o.forever) out += ":FOREVER";
    if (hasWord(o, "probes", "probe")) out += ":+PROBE";
    if (!o.ch.empty()) out += ":CH" + o.ch;
    return true;
}

bool probeStart(const Toks &t, std::string &out) {
    Opts o = parseOpts(t);
    if (!onlyWords(o, {"all", "everything"}) || !o.ch.empty()) return false;
    out = "PROBE_START:" + num(o.radio >= 0 ? o.radio : 2) + ":" + num(secsOr(o, 60));
    if (o.forever) out += ":FOREVER";
    if (hasWord(o, "all", "everything")) out += ":+ALL";
    return true;
}

bool randomStart(const Toks &t, std::string &out) {
    Opts o = parseOpts(t);
    if (!onlyWords(o, {}) || !o.ch.empty()) return false;
    out = "RANDOMIZATION_START:" + num(o.radio >= 0 ? o.radio : 2) + ":" + num(secsOr(o, 60));
    return true;
}

bool secsOnly(const std::string &verb, const Toks &t, long def, std::string &out) {
    Opts o = parseOpts(t);
    if (!onlyWords(o, {}) || !o.ch.empty() || o.radio >= 0) return false;
    out = verb + ":" + num(secsOr(o, def));
    return true;
}

const char *bandOf(const std::string &b) {
    if (b == "2.4" || b == "24" || b == "2.4ghz") return "0";
    if (b == "5" || b == "5ghz") return "1";
    if (b == "both") return "2";
    return nullptr;
}

bool pcapStart(const Toks &t, std::string &out) {
    Toks rest;
    const char *band = "0";
    for (size_t i = 0; i < t.size(); i++) {
        if (lower(t[i]) == "band") {
            if (i + 1 >= t.size() || !(band = bandOf(lower(t[i + 1])))) return false;
            i++;
        } else {
            rest.push_back(t[i]);
        }
    }
    Opts o = parseOpts(rest);
    if (!onlyWords(o, {}) || o.radio == 2) return false;
    out = "PCAP_START:" + num(o.radio == 1 ? 1 : 0) + ":" + num(o.forever ? 0 : (o.secs >= 0 ? o.secs : 300)) + ":" + band;
    if (o.forever) out += ":FOREVER";
    if (!o.ch.empty()) out += ":CH" + o.ch;
    return true;
}

int envOf(const std::string &w) {
    if (w == "open" || w == "outdoor" || w == "outdoors") return 0;
    if (w == "suburban") return 1;
    if (w == "indoor" || w == "indoors") return 2;
    if (w == "dense") return 3;
    if (w == "industrial") return 4;
    return -1;
}

bool decimal(const std::string &w) {
    if (w.empty() || !isdigit((unsigned char)w[0])) return false;
    for (char c : w)
        if (!isdigit((unsigned char)c) && c != '.') return false;
    return true;
}

bool triangulate(const Toks &t, std::string &out) {
    long secs = 60;
    int env = -1;
    std::string wifiPwr, blePwr;
    for (size_t i = 1; i < t.size(); i++) {
        const std::string w = lower(t[i]);
        long s;
        bool f;
        if (w == "for") continue;
        if ((w == "wifi" || w == "ble") && i + 1 < t.size() && decimal(t[i + 1])) {
            (w == "wifi" ? wifiPwr : blePwr) = t[++i];
        } else if (durOf(w, s, f) && !f) {
            secs = s;
        } else if (envOf(w) >= 0) {
            env = envOf(w);
        } else {
            return false;
        }
    }
    out = "TRIANGULATE_START:" + upper(t[0]) + ":" + num(secs);
    if (env >= 0 || !wifiPwr.empty() || !blePwr.empty()) out += ":" + num(env >= 0 ? env : 2);
    if (!wifiPwr.empty() || !blePwr.empty()) out += ":" + (wifiPwr.empty() ? std::string("1.0") : wifiPwr);
    if (!blePwr.empty()) out += ":" + blePwr;
    return true;
}

bool calibrate(const Toks &t, std::string &out) {
    if (t.size() < 2 || t.size() > 3) return false;
    std::string d = lower(t[1]);
    if (t.size() == 3) {
        if (lower(t[2]) != "m" && lower(t[2]) != "meters") return false;
    } else if (d.size() > 1 && d.back() == 'm') {
        d.pop_back();
    }
    if (d.empty() || !isdigit((unsigned char)d[0])) return false;
    for (char c : d)
        if (!isdigit((unsigned char)c) && c != '.') return false;
    out = "CALIBRATE:" + upper(t[0]) + ":" + d;
    return true;
}

const char *scanNameOf(const std::string &w) {
    if (w == "devices" || w == "device") return "device-scan";
    if (w == "probes" || w == "probe") return "probe-scan";
    if (w == "random" || w == "randomization") return "randomization-detection";
    if (w == "targets" || w == "target") return "target-scan";
    if (w == "drone" || w == "drones") return "drone-detection";
    if (w == "deauth") return "deauth";
    if (w == "baseline") return "baseline";
    if (w == "pcap" || w == "capture") return "pcap";
#ifdef ARDUINO_XIAO_ESP32C5
    if (w == "fpv") return "fpv-video";
#endif
    return nullptr;
}

bool vibscan(const Toks &t, std::string &out) {
    if (t.size() == 1 && onOff(lower(t[0])) == 0) {
        out = "VIBSCAN_SET:0:0:0";
        return true;
    }
    const char *name = nullptr;
    long secs = 300, cd = -1;
    int intr = -1;
    for (size_t i = 0; i < t.size(); i++) {
        const std::string w = lower(t[i]);
        long s;
        bool f;
        if (w == "for") continue;
        if (w == "cooldown") {
            if (i + 1 >= t.size() || !durOf(lower(t[i + 1]), s, f) || f) return false;
            cd = s;
            i++;
        } else if (w == "interrupt") {
            if (i + 1 >= t.size() || (intr = onOff(lower(t[i + 1]))) < 0) return false;
            i++;
        } else if (scanNameOf(w)) {
            name = scanNameOf(w);
        } else if (durOf(w, s, f)) {
            secs = s;
        } else {
            return false;
        }
    }
    if (!name || (intr >= 0 && cd < 0)) return false;
    out = std::string("VIBSCAN_SET:1:") + name + ":" + num(secs);
    if (cd >= 0) out += ":" + num(cd);
    if (intr >= 0) out += ":" + num(intr);
    return true;
}

bool csiMotion(const Toks &t, std::string &out) {
    Toks rest;
    std::string extra;
    for (size_t i = 0; i < t.size(); i++) {
        const std::string w = lower(t[i]);
        if (w == "solicit" || w == "gap") {
            if (i + 1 >= t.size()) return false;
            const std::string v = lower(t[++i]);
            if (w == "solicit") {
                std::string ms = v;
                if (ms.size() > 2 && ms.compare(ms.size() - 2, 2, "ms") == 0) ms.resize(ms.size() - 2);
                if (!allDigits(ms)) return false;
                extra += ":SOLICIT" + ms;
            } else {
                long s;
                bool f;
                if (!durOf(v, s, f) || f) return false;
                extra += ":GAP" + num(s);
            }
        } else {
            rest.push_back(t[i]);
        }
    }
    Opts o = parseOpts(rest);
    if (!onlyWords(o, {"telem", "raw", "listen", "transmit", "mgmt", "data"}) || o.radio >= 0) return false;
    out = "CSI_MOTION_START:" + num(o.forever ? 0 : (o.secs >= 0 ? o.secs : 0));
    if (o.forever || o.secs < 0) out += ":FOREVER";
    if (!o.ch.empty()) out += ":CH" + o.ch;
    for (const auto &w : o.words) {
        if (w == "telem") out += ":TELEM";
        else if (w == "raw") out += ":RAW";
        else if (w == "listen") out += ":LISTEN_ONLY";
        else if (w == "transmit") out += ":ALLOW_TRANSMIT";
        else if (w == "mgmt") out += ":MGMTONLY";
        else if (w == "data") out += ":MGMTDATA";
    }
    out += extra;
    return true;
}

bool minutesOnly(const std::string &verb, const Toks &t, std::string &out) {
    if (t.size() != 1) return false;
    const std::string w = lower(t[0]);
    long m;
    if (allDigits(w)) {
        m = atol(w.c_str());
    } else {
        long s;
        bool f;
        if (!durOf(w, s, f) || f || s % 60) return false;
        m = s / 60;
    }
    out = verb + ":" + num(m);
    return true;
}

bool autoerase(const Toks &t, std::string &out) {
    const std::string &answer = t.back();
    if (t.size() == 1) {
        out = "AUTOERASE_ENABLE:" + answer;
        return true;
    }
    long v[5] = {-1, -1, -1, -1, -1};
    const size_t n = t.size() - 1;
    if (n % 2) return false;
    for (size_t i = 0; i < n; i += 2) {
        const std::string k = lower(t[i]);
        const std::string val = lower(t[i + 1]);
        long s;
        bool f;
        int idx;
        if (k == "setup") idx = 0;
        else if (k == "erase") idx = 1;
        else if (k == "moves" || k == "vibs" || k == "taps") idx = 2;
        else if (k == "window") idx = 3;
        else if (k == "cooldown") idx = 4;
        else return false;
        if (idx == 2) {
            if (!allDigits(val)) return false;
            s = atol(val.c_str());
        } else if (!durOf(val, s, f) || f) {
            return false;
        }
        v[idx] = s;
    }
    for (long x : v)
        if (x < 0) return false;
    out = "AUTOERASE_ENABLE:" + num(v[0]) + ":" + num(v[1]) + ":" + num(v[2]) + ":" + num(v[3]) + ":" + num(v[4]) + ":" + answer;
    return true;
}

bool boolCmd(const std::string &verb, const Toks &t, std::string &out) {
    if (t.size() != 1) return false;
    const int b = onOff(lower(t[0]));
    if (b < 0) return false;
    out = verb + ":" + num(b);
    return true;
}

std::string radioName(const std::string &w) {
    const std::string l = lower(w);
    if (l == "meshtastic") return "Meshtastic";
    if (l == "meshcore") return "MeshCore";
    return w;
}

bool csiCfg(const Toks &t, std::string &out) {
    std::string r = "CSI_CFG";
    for (size_t i = 0; i < t.size(); i++) {
        std::string k = lower(t[i]);
        if (k.find('=') != std::string::npos) {
            r += ":" + upper(k);
            continue;
        }
        if (i + 1 >= t.size()) return false;
        std::string v = lower(t[++i]);
        if (k == "motion" || k == "min_motion" || k == "minmotion") k = "MIN_MOTION";
        else if (k == "clear" || k == "clear_after" || k == "clearafter") k = "CLEAR_AFTER";
        else if (k == "channel" || k == "ch") k = "CH";
        else if (k == "random" || k == "allow_random") k = "ALLOW_RANDOM";
        else if (k == "require_ce") k = "REQUIRE_CE";
        else k = upper(k);
        long s;
        bool f;
        if ((k == "MIN_MOTION" || k == "CLEAR_AFTER") && durOf(v, s, f) && !f) v = num(s);
        r += ":" + k + "=" + upper(v);
    }
    out = r;
    return true;
}

void addDay(int &y, int &mo, int &d) {
    static const int dim[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int n = dim[mo - 1];
    if (mo == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) n = 29;
    if (++d > n) {
        d = 1;
        if (++mo > 12) {
            mo = 1;
            y++;
        }
    }
}

bool timeOf(const std::string &w, int &hh, int &mm) {
    int h = -1, m = 0;
    char ampm[4] = {0};
    if (sscanf(w.c_str(), "%d:%d%3s", &h, &m, ampm) >= 2 || sscanf(w.c_str(), "%d%3s", &h, ampm) == 2) {
        const std::string ap = ampm;
        if (ap == "am" || ap == "pm") {
            if (h < 1 || h > 12) return false;
            h = h % 12 + (ap == "pm" ? 12 : 0);
        } else if (!ap.empty()) {
            return false;
        } else if (w.find(':') == std::string::npos) {
            return false;
        }
        if (h < 0 || h > 23 || m < 0 || m > 59) return false;
        hh = h;
        mm = m;
        return true;
    }
    return false;
}

bool schedAdd(const Toks &t, const struct tm *now, std::string &out) {
    std::string scan, chs;
    int radio = 2, hh = -1, mm = 0, y = 0, mo = 0, d = 0;
    bool haveDate = false, tomorrow = false, all = false, forever = false;
    long rep = 0, secs = 300;
    for (size_t i = 0; i < t.size(); i++) {
        const std::string w = lower(t[i]);
        long s;
        bool f;
        if (w == "at" || w == "on" || w == "today") continue;
        if (scan.empty() && scanNameOf(w)) {
            scan = scanNameOf(w);
        } else if (radioOf(w) >= 0) {
            radio = radioOf(w);
        } else if (timeOf(w, hh, mm)) {
            continue;
        } else if (sscanf(w.c_str(), "%4d-%2d-%2d", &y, &mo, &d) == 3) {
            haveDate = true;
        } else if (w == "tomorrow") {
            tomorrow = true;
        } else if (w == "once") {
            rep = 0;
        } else if (w == "hourly") {
            rep = 3600;
        } else if (w == "daily") {
            rep = 86400;
        } else if (w == "weekly") {
            rep = 604800;
        } else if (w == "every") {
            if (i + 1 >= t.size() || !durOf(lower(t[i + 1]), s, f) || f) return false;
            rep = s;
            i++;
        } else if (w == "for") {
            if (i + 1 >= t.size() || !durOf(lower(t[i + 1]), s, f)) return false;
            secs = s;
            forever = f;
            i++;
        } else if (w == "all") {
            all = true;
        } else if (w == "ch" || w == "channel" || w == "channels") {
            if (i + 1 >= t.size() || !chansOf(lower(t[i + 1]), chs)) return false;
            i++;
        } else if (durOf(w, s, f)) {
            secs = s;
            forever = f;
        } else {
            return false;
        }
    }
    if (scan.empty() || hh < 0) return false;
    if (haveDate && (mo < 1 || mo > 12 || d < 1 || d > 31)) return false;
    if (!haveDate) {
        if (!now) return false;
        y = now->tm_year + 1900;
        mo = now->tm_mon + 1;
        d = now->tm_mday;
        if (tomorrow || hh < now->tm_hour || (hh == now->tm_hour && mm <= now->tm_min)) addDay(y, mo, d);
    }
    std::string route, fields;
    const std::string m = num(radio);
    if (scan == "target-scan") {
        route = "/scan";
        fields = "mode=" + m;
    } else if (scan == "drone-detection") {
        route = "/drone";
        fields = "droneScanMode=" + m;
    } else {
        route = "/sniffer";
        fields = "detection=" + scan;
        if (scan == "device-scan") fields += "&deviceScanMode=" + m;
        else if (scan == "probe-scan") fields += "&probeScanMode=" + m + (all ? "&broadcastAll=1" : "");
        else if (scan == "randomization-detection") fields += "&randomizationMode=" + m;
        else if (scan == "pcap") fields += std::string("&pcapRadio=") + (radio == 1 ? "1" : "0");
    }
    fields += forever ? std::string("&forever=1") : "&secs=" + num(secs);
    if (!chs.empty()) fields += (scan == "pcap" ? "&pcapChannels=" : "&ch=") + chs;
    char when[64];
    snprintf(when, sizeof(when), "%04d-%02d-%02dT%02d:%02d", y, mo, d, hh, mm);
    out = std::string("SCHED_ADD:") + when + "|" + num(rep) + "|" + route + "|" + fields;
    return true;
}

bool oneArg(const std::string &v, const Toks &t, const std::string &arg, std::string &out) {
    if (t.size() != 1) return false;
    out = v + ":" + arg;
    return true;
}

std::string stripMb(const std::string &w) {
    const std::string l = lower(w);
    return (l.size() > 2 && l.compare(l.size() - 2, 2, "mb") == 0) ? l.substr(0, l.size() - 2) : l;
}

}  // namespace

bool translate(const std::string &verb, const std::string &args, const struct tm *localNow, std::string &out) {
    const Toks t = split(args);
    const std::string &v = verb;
    if (v == "SCAN_START") return scanStart(t, out);
    if (v == "DEVICE_SCAN_START") return deviceScan(t, out);
    if (v == "PROBE_START") return probeStart(t, out);
    if (v == "RANDOMIZATION_START") return randomStart(t, out);
    if (v == "DRONE_START" || v == "DEAUTH_START" || v == "BASELINE_START") return secsOnly(v, t, 300, out);
#ifdef ARDUINO_XIAO_ESP32C5
    if (v == "FPV_START") return secsOnly(v, t, 300, out);
#endif
    if (v == "PCAP_START") return pcapStart(t, out);
    if (v == "CSI_MOTION_START") return csiMotion(t, out);
    if (t.empty()) return false;
    if (v == "TRIANGULATE_START") return triangulate(t, out);
    if (v == "CALIBRATE") return calibrate(t, out);
    if (v == "VIBSCAN_SET") return vibscan(t, out);
    if (v == "SCHED_ADD") return schedAdd(t, localNow, out);
    if (v == "HB_INTERVAL" || v == "BATTERY_SAVER_START") return minutesOnly(v, t, out);
    if (v == "AUTOERASE_ENABLE") return autoerase(t, out);
    if (v == "BLE_CLASSIFY" || v == "BLE_LONGRANGE" || v == "SENTINEL_BOOT" || v == "ATTACKER_TRILAT" ||
        v == "CONFIG_SESSION_DEDUP")
        return boolCmd(v, t, out);
    if (v == "BASELINE_TRILAT") {
        if (t.size() > 2) return false;
        const int b = onOff(lower(t[0]));
        if (b < 0) return false;
        if (t.size() == 1) {
            out = v + ":" + num(b);
            return true;
        }
        long s;
        bool f;
        if (!b || !durOf(lower(t[1]), s, f) || f || s < 10 || s > 3600) return false;
        out = v + ":1:" + num(s);
        return true;
    }
    if (v == "CSI_CFG") return csiCfg(t, out);
    if (v == "GROUP") {
        if (t.size() != 2 || onOff(lower(t[1])) < 0) return false;
        out = "GROUP:" + lower(t[0]) + ":" + (onOff(lower(t[1])) ? "on" : "off");
        return true;
    }
    if (v == "FACTORY_RESET") {
        if (t.size() != 2) return false;
        out = "FACTORY_RESET:" + upper(t[0]) + ":" + t[1];
        return true;
    }
    if (v == "CONFIG_ERASE_PSK") {
        if (t.size() != 2) return false;
        out = "CONFIG_ERASE_PSK:" + t[0] + ":" + t[1];
        return true;
    }
    if (v == "CONFIG_CHANNELS") {
        std::string c;
        if (t.size() != 1 || !chansOf(lower(t[0]), c)) return false;
        out = "CONFIG_CHANNELS:" + c;
        return true;
    }
    if (v == "CONFIG_DEDUP_TTL") {
        long s;
        bool f;
        if (t.size() != 1 || !durOf(lower(t[0]), s, f) || f) return false;
        out = "CONFIG_DEDUP_TTL:" + num(s);
        return true;
    }
    if (v == "PCAP_AUTO") {
        if (t.size() != 2) return false;
        const std::string a = stripMb(t[0]), b = stripMb(t[1]);
        if (!allDigits(a) || !allDigits(b)) return false;
        out = "PCAP_AUTO:" + a + "," + b;
        return true;
    }
    if (v == "PCAP_LIMITS") {
        const std::string a = stripMb(t[0]);
        return allDigits(a) && oneArg(v, t, a, out);
    }
    if (v == "SD_REPAIR") return oneArg(v, t, upper(t[0]), out);
    if (v == "CONFIG_TARGETS") {
        out = "CONFIG_TARGETS:" + (args.find('|') != std::string::npos ? args.substr(args.find_first_not_of(" \t")) : join(t, 0, "|"));
        return true;
    }
    if (v == "RADIO_KNOWN_ADD") {
        if (t.size() < 2) return false;
        out = "RADIO_KNOWN_ADD:" + upper(t[0]) + ":" + radioName(t[1]);
        if (t.size() > 2) out += ":" + join(t, 2, " ");
        return true;
    }
    if (v == "SELF_RADIO_SET") return oneArg(v, t, radioName(t[0]), out);
    if (v == "SENTINEL_MODE") return oneArg(v, t, lower(t[0]), out);
    if (v == "RADIO_KNOWN_DEL" || v == "CSI_EXCLUDE") return oneArg(v, t, upper(t[0]), out);
    if (v == "CONFIG_BAND") {
        const char *m = bandOf(lower(t[0]));
        return m && oneArg(v, t, m, out);
    }
    if (v == "CONFIG_GPS") {
        if (t.size() == 1 && (lower(t[0]) == "off" || lower(t[0]) == "clear")) {
            out = "CONFIG_GPS:OFF";
            return true;
        }
        if (t.size() == 2 && isNumber(t[0]) && isNumber(t[1])) {
            out = "CONFIG_GPS:" + t[0] + "," + t[1];
            return true;
        }
        const size_t comma = t.size() == 1 ? t[0].find(',') : std::string::npos;
        if (comma != std::string::npos && isNumber(t[0].substr(0, comma)) && isNumber(t[0].substr(comma + 1))) {
            out = "CONFIG_GPS:" + t[0];
            return true;
        }
        return false;
    }
    if (v == "ERASE_FORCE" || v == "ERASE_CANCEL" || v == "AUTOERASE_DISABLE" || v == "INCIDENTS" ||
        v == "CONFIG_RSSI" || v == "CONFIG_NODEID" || v == "SCHED_DEL")
        return oneArg(v, t, t[0], out);
    if (v == "CAMPAIGN_START" || v == "DETECT_CFG") {
        out = v + ":" + args.substr(args.find_first_not_of(" \t"));
        return true;
    }
    return false;
}

}  // namespace humancmd
