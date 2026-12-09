// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace fleetdev {

constexpr size_t kIdLen = 6;
constexpr size_t kNameLen = 30;
constexpr size_t kMaxBy = 8;
constexpr size_t kRowB64 = 11;
constexpr size_t kRowMax = kRowB64 + 1 + kNameLen;
constexpr uint32_t kRowGapMs = 5000;
constexpr size_t kMaxTracks = 8;
constexpr uint16_t kMaxSeq = 1024;
constexpr uint8_t kMaxAsks = 6;
constexpr uint8_t kMaxAskTotal = 40;
constexpr uint32_t kDoneSettleMs = 3000;
constexpr uint32_t kAskBaseMs = 20000;
constexpr uint32_t kAskPerFrameMs = 6000;
constexpr uint32_t kLateDoneMs = 45000;
constexpr size_t kAskListLen = 90;
constexpr uint16_t kAskMaxFrames = 32;

struct By {
    char node[kIdLen];
    int8_t rssi;
    uint32_t atMs;
};

struct Dev {
    uint8_t mac[6];
    uint8_t ch;
    bool ble;
    uint8_t nBy;
    char name[kNameLen + 1];
    uint32_t lastMs;
    By by[kMaxBy];
};

struct Row {
    char node[kIdLen];
    uint8_t mac[6];
    bool ble;
    int8_t rssi;
    uint8_t ch;
    char name[kNameLen + 1];
};

struct Track {
    bool used;
    bool commanded;
    bool acked;
    bool done;
    bool closed;
    char node[kIdLen];
    uint16_t frames;
    uint8_t asks;
    uint8_t idle;
    uint16_t lastMissing;
    uint32_t rows;
    uint32_t startMs;
    uint32_t endMs;
    uint32_t askAtMs;
    uint8_t have[kMaxSeq / 8];
};

struct Table {
    Dev *devs;
    size_t cap;
    size_t n;
    char lastNode[kIdLen];
    uint32_t lastMs;
    Track tracks[kMaxTracks];
    uint32_t allSecs;
    uint32_t allUntilMs;
    uint16_t askNo;
    char self[kIdLen];
};

enum : uint8_t { NOTE_SAME = 0, NOTE_NEW_DEV = 1, NOTE_NEW_NODE = 2 };
enum : uint8_t { CTL_NONE = 0, CTL_STARTED, CTL_DONE };
enum : uint8_t { ASK_NONE = 0, ASK_SEND, ASK_COMPLETE, ASK_GAVE_UP };

struct Ask {
    char node[kIdLen];
    char cmd[kAskListLen + 24];
    uint16_t frames;
    uint16_t missing;
    uint32_t rows;
};

using RowFn = void (*)(const Row &r, void *ctx);

size_t encodeRow(const uint8_t mac[6], bool ble, int rssi, uint8_t ch, const char *name, char *out, size_t cap);
size_t frameHead(const char *node, uint16_t seq, char *out, size_t cap);

void begin(Table &t, Dev *storage, size_t cap);
void clear(Table &t);
size_t parse(Table &t, const char *line, uint32_t now, RowFn fn, void *ctx);
uint8_t note(Table &t, const Row &r, uint32_t now, const Dev **dev);
size_t nodeCount(const Table &t);
uint8_t control(Table &t, const char *line, uint32_t now, char node[kIdLen]);
void commanded(Table &t, const char *target, const char *cmd, uint32_t now);
uint8_t nextAsk(Table &t, uint32_t now, Ask &out);

}
