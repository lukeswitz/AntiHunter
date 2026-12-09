// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "fleet_devices.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace fleetdev {

namespace {

const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int b64Val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool isIdChar(char c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); }

int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

bool hexByte(const char *p, uint8_t &out) {
    int h = hexVal(p[0]), l = hexVal(p[1]);
    if (h < 0 || l < 0) return false;
    out = (uint8_t)(h << 4 | l);
    return true;
}

bool macColon(const char *p, uint8_t mac[6]) {
    for (int i = 0; i < 6; i++) {
        if (!hexByte(p + i * 3, mac[i])) return false;
        if (i < 5 && p[i * 3 + 2] != ':') return false;
    }
    return true;
}

bool macHex(const char *p, uint8_t mac[6]) {
    for (int i = 0; i < 6; i++)
        if (!hexByte(p + i * 2, mac[i])) return false;
    return true;
}

bool idToken(const char *p, size_t len, char out[kIdLen]) {
    if (len < 2 || len > kIdLen - 1) return false;
    for (size_t i = 0; i < len; i++)
        if (!isIdChar(p[i])) return false;
    memcpy(out, p, len);
    out[len] = 0;
    return true;
}

bool senderBefore(const char *line, const char *at, char out[kIdLen]) {
    if (at - line < 4 || at[-1] != ' ' || at[-2] != ':') return false;
    const char *end = at - 2;
    const char *start = end;
    while (start > line && start[-1] != ' ') start--;
    return idToken(start, (size_t)(end - start), out);
}

bool fields(const char *p, Row &r) {
    if (p[0] != ' ' || (p[1] != 'W' && p[1] != 'B') || p[2] != ' ') return false;
    r.ble = p[1] == 'B';
    p += 3;
    char *end = nullptr;
    long rssi = strtol(p, &end, 10);
    if (end == p || rssi < -128 || rssi > 0) return false;
    r.rssi = (int8_t)rssi;
    p = end;
    r.ch = 0;
    r.name[0] = 0;
    if (p[0] == ' ' && p[1] == 'C' && p[2] >= '0' && p[2] <= '9') {
        long ch = strtol(p + 2, &end, 10);
        if (ch > 0 && ch < 256) r.ch = (uint8_t)ch;
        p = end;
    }
    if (p[0] == ' ' && p[1] == 'N' && p[2] == ':') {
        size_t n = 0;
        for (const char *q = p + 3; *q && *q != '\n' && *q != '\r' && n < kNameLen; ++q) r.name[n++] = *q;
        r.name[n] = 0;
    }
    return true;
}

bool compactAt(const char *p) {
    for (int i = 0; i < 12; i++)
        if (hexVal(p[i]) < 0) return false;
    return p[12] == ' ';
}

enum : uint8_t { SEG_NONE = 0, SEG_DV, SEG_DEVICE, SEG_COMPACT, SEG_ACK, SEG_DONE };

uint8_t locate(const char *line, char node[kIdLen], const char **body) {
    const char *p = line;
    for (int i = 0; i < 3; i++) {
        const char *sep = strstr(p, ": ");
        if (!sep) return SEG_NONE;
        const size_t len = (size_t)(sep - p);
        const char *rest = sep + 2;
        if (!senderBefore(line, rest, node) || strlen(node) != len) {
            if (i != 0 || len == 0 || memchr(p, ' ', len)) return SEG_NONE;
            p = rest;
            continue;
        }
        *body = rest;
        if (rest[0] == 'D' && rest[1] == 'V' && rest[2] >= '0' && rest[2] <= '9') return SEG_DV;
        if (strncmp(rest, "DEVICE:", 7) == 0) return SEG_DEVICE;
        if (strncmp(rest, "DEVICE_SCAN_ACK:STARTED", 23) == 0) return SEG_ACK;
        if (strncmp(rest, "SCAN_DONE: ", 11) == 0) return SEG_DONE;
        if (compactAt(rest)) return SEG_COMPACT;
        const char *next = strstr(rest, ": ");
        char relayed[kIdLen];
        if (!next || !idToken(rest, (size_t)(next - rest), relayed)) return SEG_NONE;
        p = rest;
    }
    return SEG_NONE;
}

bool decodeRow(const char *p, size_t len, Row &r) {
    if (len < kRowB64) return false;
    uint8_t b[9] = {0};
    uint32_t acc = 0;
    int bits = 0;
    size_t nb = 0;
    for (size_t i = 0; i < kRowB64; i++) {
        int v = b64Val(p[i]);
        if (v < 0) return false;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (nb < sizeof(b)) b[nb++] = (uint8_t)(acc >> bits);
        }
    }
    if (nb < 8) return false;
    memcpy(r.mac, b, 6);
    r.ble = (b[6] & 0x80) != 0;
    r.rssi = (int8_t)(-(int)(b[6] & 0x7F));
    r.ch = b[7];
    r.name[0] = 0;
    if (len > kRowB64) {
        if (p[kRowB64] != '~') return false;
        size_t n = len - kRowB64 - 1;
        if (n > kNameLen) n = kNameLen;
        memcpy(r.name, p + kRowB64 + 1, n);
        r.name[n] = 0;
    }
    return true;
}

Track *findTrack(Table &t, const char *node, bool create) {
    size_t freeAt = kMaxTracks, oldestAt = kMaxTracks;
    for (size_t i = 0; i < kMaxTracks; i++) {
        const Track &k = t.tracks[i];
        if (k.used && strcmp(k.node, node) == 0) return &t.tracks[i];
        if (!k.used && freeAt == kMaxTracks) freeAt = i;
        if (k.used && (oldestAt == kMaxTracks || (int32_t)(k.startMs - t.tracks[oldestAt].startMs) < 0)) oldestAt = i;
    }
    if (!create) return nullptr;
    Track *k = &t.tracks[freeAt < kMaxTracks ? freeAt : oldestAt];
    memset(k, 0, sizeof(*k));
    k->used = true;
    memcpy(k->node, node, kIdLen);
    return k;
}

void resetTrack(Track &k, uint32_t now) {
    k.acked = false;
    k.done = false;
    k.closed = false;
    k.frames = 0;
    k.asks = 0;
    k.idle = 0;
    k.lastMissing = 0;
    k.rows = 0;
    k.startMs = now;
    k.askAtMs = 0;
    memset(k.have, 0, sizeof(k.have));
}

uint32_t scanSecs(const char *cmd) {
    if (strstr(cmd, "FOREVER")) return 0;
    const char *a = strchr(cmd, ':');
    const char *b = a ? strchr(a + 1, ':') : nullptr;
    return b ? (uint32_t)strtoul(b + 1, nullptr, 10) : 0;
}

bool allActive(const Table &t, uint32_t now) { return t.allUntilMs && (int32_t)(t.allUntilMs - now) > 0; }

Track *trackFor(Table &t, const char *node, uint32_t now) {
    Track *k = findTrack(t, node, false);
    if (k) return k;
    k = findTrack(t, node, true);
    resetTrack(*k, now);
    k->commanded = allActive(t, now);
    k->endMs = k->commanded && t.allSecs ? now + t.allSecs * 1000u : 0;
    return k;
}

void markSeq(Table &t, const char *node, uint16_t seq, uint32_t now) {
    if (seq == 0 || seq >= kMaxSeq || strcmp(node, t.self) == 0) return;
    Track *k = trackFor(t, node, now);
    if (!k->startMs) k->startMs = now;
    k->have[seq >> 3] |= (uint8_t)(1u << (seq & 7));
}

bool hasSeq(const Track &k, uint16_t seq) { return (k.have[seq >> 3] >> (seq & 7)) & 1; }

void countRow(Table &t, const char *node, uint32_t now) {
    Track *k = findTrack(t, node, false);
    if (!k) return;
    k->rows++;
    if (k->commanded && !k->done && (int32_t)(now + kAskBaseMs - k->askAtMs) > 0) k->askAtMs = now + kAskBaseMs;
}

}

size_t encodeRow(const uint8_t mac[6], bool ble, int rssi, uint8_t ch, const char *name, char *out, size_t cap) {
    if (cap < kRowB64 + 1) return 0;
    if (rssi > 0) rssi = 0;
    if (rssi < -127) rssi = -127;
    const uint8_t b[9] = {mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], (uint8_t)((ble ? 0x80 : 0) | (uint8_t)(-rssi)), ch, 0};
    size_t n = 0;
    for (size_t i = 0; i < 9 && n < kRowB64; i += 3) {
        uint32_t v = (uint32_t)b[i] << 16 | (uint32_t)b[i + 1] << 8 | b[i + 2];
        for (int s = 18; s >= 0 && n < kRowB64; s -= 6) out[n++] = kB64[(v >> s) & 0x3F];
    }
    if (name && name[0]) {
        size_t start = n;
        if (n + 2 < cap) out[n++] = '~';
        for (const char *q = name; *q && n + 1 < cap && n - start - 1 < kNameLen; ++q) {
            char c = *q;
            if (c < 32 || c > 126 || c == '|') c = '_';
            out[n++] = c;
        }
        if (n == start + 1) n = start;
    }
    out[n] = 0;
    return n;
}

size_t frameHead(const char *node, uint16_t seq, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s: DV%u", node, (unsigned)seq);
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

void begin(Table &t, Dev *storage, size_t cap) {
    t.devs = storage;
    t.cap = storage ? cap : 0;
    clear(t);
    memset(t.tracks, 0, sizeof(t.tracks));
    t.allSecs = 0;
    t.allUntilMs = 0;
    t.askNo = 0;
    t.self[0] = 0;
}

void clear(Table &t) {
    t.n = 0;
    t.lastNode[0] = 0;
    t.lastMs = 0;
}

size_t parse(Table &t, const char *line, uint32_t now, RowFn fn, void *ctx) {
    if (!line || line[0] == '[') return 0;
    Row r;
    const char *body = nullptr;
    const uint8_t seg = locate(line, r.node, &body);
    if (seg == SEG_DV) {
        char *end = nullptr;
        unsigned long seq = strtoul(body + 2, &end, 10);
        if (*end != '|') return 0;
        size_t rows = 0;
        const char *p = end + 1;
        while (*p) {
            const char *q = strchr(p, '|');
            size_t len = q ? (size_t)(q - p) : strlen(p);
            while (len && (p[len - 1] == '\r' || p[len - 1] == '\n')) len--;
            if (decodeRow(p, len, r)) {
                countRow(t, r.node, now);
                if (fn) fn(r, ctx);
                rows++;
            }
            if (!q) break;
            p = q + 1;
        }
        if (rows) markSeq(t, r.node, (uint16_t)(seq < kMaxSeq ? seq : 0), now);
        return rows;
    }
    if (seg == SEG_DEVICE) {
        if (!macColon(body + 7, r.mac) || !fields(body + 24, r)) return 0;
        memcpy(t.lastNode, r.node, kIdLen);
        t.lastMs = now;
        countRow(t, r.node, now);
        if (fn) fn(r, ctx);
        return 1;
    }
    if (seg == SEG_NONE && compactAt(line)) {
        if (!t.lastNode[0] || (uint32_t)(now - t.lastMs) > kRowGapMs) return 0;
        memcpy(r.node, t.lastNode, kIdLen);
        if (!macHex(line, r.mac) || !fields(line + 12, r)) return 0;
        t.lastMs = now;
        countRow(t, r.node, now);
        if (fn) fn(r, ctx);
        return 1;
    }
    if (seg != SEG_COMPACT || !macHex(body, r.mac) || !fields(body + 12, r)) return 0;
    memcpy(t.lastNode, r.node, kIdLen);
    t.lastMs = now;
    countRow(t, r.node, now);
    if (fn) fn(r, ctx);
    return 1;
}

uint8_t note(Table &t, const Row &r, uint32_t now, const Dev **devOut) {
    if (devOut) *devOut = nullptr;
    if (!t.devs || !t.cap) return NOTE_SAME;
    Dev *d = nullptr;
    for (size_t i = 0; i < t.n; i++) {
        if (memcmp(t.devs[i].mac, r.mac, 6) == 0) { d = &t.devs[i]; break; }
    }
    uint8_t res = NOTE_SAME;
    if (!d) {
        if (t.n < t.cap) {
            d = &t.devs[t.n++];
        } else {
            d = &t.devs[0];
            for (size_t i = 1; i < t.n; i++)
                if ((int32_t)(t.devs[i].lastMs - d->lastMs) < 0) d = &t.devs[i];
        }
        memset(d, 0, sizeof(*d));
        memcpy(d->mac, r.mac, 6);
        res = NOTE_NEW_DEV;
    }
    d->ble = r.ble;
    if (r.ch) d->ch = r.ch;
    if (r.name[0]) memcpy(d->name, r.name, sizeof(d->name));
    d->lastMs = now;
    By *b = nullptr;
    for (uint8_t i = 0; i < d->nBy; i++) {
        if (strcmp(d->by[i].node, r.node) == 0) { b = &d->by[i]; break; }
    }
    if (!b) {
        if (d->nBy < kMaxBy) {
            b = &d->by[d->nBy++];
        } else {
            b = &d->by[0];
            for (uint8_t i = 1; i < d->nBy; i++)
                if ((int32_t)(d->by[i].atMs - b->atMs) < 0) b = &d->by[i];
        }
        memcpy(b->node, r.node, kIdLen);
        if (res == NOTE_SAME) res = NOTE_NEW_NODE;
    }
    b->rssi = r.rssi;
    b->atMs = now;
    if (devOut) *devOut = d;
    return res;
}

size_t nodeCount(const Table &t) {
    char ids[48][kIdLen];
    size_t n = 0;
    for (size_t i = 0; i < t.n; i++) {
        for (uint8_t j = 0; j < t.devs[i].nBy; j++) {
            const char *id = t.devs[i].by[j].node;
            size_t k = 0;
            while (k < n && strcmp(ids[k], id) != 0) k++;
            if (k == n && n < 48) memcpy(ids[n++], id, kIdLen);
        }
    }
    return n;
}

uint8_t control(Table &t, const char *line, uint32_t now, char node[kIdLen]) {
    if (!line || line[0] == '[') return CTL_NONE;
    const char *body = nullptr;
    const uint8_t seg = locate(line, node, &body);
    if (seg == SEG_ACK) {
        if (strcmp(node, t.self) == 0) return CTL_NONE;
        Track *k = findTrack(t, node, false);
        if (k && k->commanded && !k->acked && !k->closed) {
            k->acked = true;
            if (!k->startMs) k->startMs = now;
            return CTL_STARTED;
        }
        if (!k) k = findTrack(t, node, true);
        resetTrack(*k, now);
        const bool all = allActive(t, now);
        k->commanded = all;
        k->acked = true;
        k->endMs = all && t.allSecs ? now + t.allSecs * 1000u : 0;
        return CTL_STARTED;
    }
    if (seg == SEG_DONE) {
        if (strcmp(node, t.self) == 0) return CTL_NONE;
        Track *k = trackFor(t, node, now);
        if (!k->startMs) k->startMs = now;
        const char *f = strstr(body, " F=");
        k->frames = f ? (uint16_t)strtoul(f + 3, nullptr, 10) : 0;
        if (k->frames >= kMaxSeq) k->frames = kMaxSeq - 1;
        if (!k->done) k->askAtMs = now + kDoneSettleMs;
        k->done = true;
        return CTL_DONE;
    }
    return CTL_NONE;
}

void commanded(Table &t, const char *target, const char *cmd, uint32_t now) {
    if (strcmp(cmd, "STOP") == 0) {
        const bool all = strcmp(target, "ALL") == 0;
        if (all) t.allUntilMs = 0;
        for (Track &k : t.tracks)
            if (k.used && (all || strcmp(k.node, target) == 0)) k.closed = true;
        return;
    }
    if (strncmp(cmd, "DEVICE_SCAN_START:", 18) != 0) return;
    const uint32_t secs = scanSecs(cmd);
    if (strcmp(target, "ALL") == 0) {
        t.allSecs = secs;
        t.allUntilMs = now + 600000u;
        return;
    }
    char id[kIdLen];
    if (!idToken(target, strlen(target), id) || strcmp(id, t.self) == 0) return;
    Track *k = findTrack(t, id, true);
    resetTrack(*k, 0);
    k->commanded = true;
    k->endMs = secs ? now + secs * 1000u : 0;
}

uint8_t nextAsk(Table &t, uint32_t now, Ask &out) {
    for (Track &k : t.tracks) {
        if (!k.used || !k.commanded || k.closed || (!k.startMs && !k.endMs)) continue;
        memcpy(out.node, k.node, kIdLen);
        out.rows = k.rows;
        out.frames = k.frames;
        if (k.done) {
            uint16_t missing = 0;
            for (uint16_t s = 1; s <= k.frames; s++)
                if (!hasSeq(k, s)) missing++;
            out.missing = missing;
            if (!missing) {
                k.closed = true;
                return ASK_COMPLETE;
            }
            if ((int32_t)(now - k.askAtMs) < 0) continue;
            k.idle = (k.asks && missing >= k.lastMissing) ? (uint8_t)(k.idle + 1) : 0;
            k.lastMissing = missing;
            if (k.idle >= kMaxAsks || k.asks >= kMaxAskTotal) {
                k.closed = true;
                return ASK_GAVE_UP;
            }
            t.askNo = (uint16_t)(t.askNo % 9999 + 1);
            int n = snprintf(out.cmd, sizeof(out.cmd), "DEVICE_RESEND:%u:", (unsigned)t.askNo);
            uint16_t listed = 0;
            for (uint16_t s = 1; s <= k.frames && listed < kAskMaxFrames; s++) {
                if (hasSeq(k, s)) continue;
                char num[8];
                int w = snprintf(num, sizeof(num), "%s%u", listed ? "," : "", (unsigned)s);
                if ((size_t)(n + w) >= sizeof(out.cmd) || (size_t)(n + w) > kAskListLen + 18) break;
                memcpy(out.cmd + n, num, (size_t)w + 1);
                n += w;
                listed++;
            }
            if (k.asks < 255) k.asks++;
            k.askAtMs = now + kAskBaseMs + kAskPerFrameMs * listed;
            return ASK_SEND;
        }
        if (!k.endMs || (int32_t)(now - (k.endMs + kLateDoneMs)) < 0 || (int32_t)(now - k.askAtMs) < 0) continue;
        out.missing = 0;
        if (k.asks >= kMaxAsks) {
            k.closed = true;
            return ASK_GAVE_UP;
        }
        t.askNo = (uint16_t)(t.askNo % 9999 + 1);
        snprintf(out.cmd, sizeof(out.cmd), "DEVICE_RESEND:%u:", (unsigned)t.askNo);
        k.asks++;
        k.askAtMs = now + kAskBaseMs;
        return ASK_SEND;
    }
    return ASK_NONE;
}

}
