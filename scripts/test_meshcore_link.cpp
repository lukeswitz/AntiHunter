// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <string>
#include <vector>

#include "hardware.h"
#include "meshcore_link.h"
#include "ah_network.h"
#include <Preferences.h>

uint32_t g_fakeMillis = 1000;
HostSerial Serial;
HostRadioSerial Serial1;
Preferences prefs;
SemaphoreHandle_t serial1Mutex = (void *)1;
unsigned long lastSaveTime = 1;
static int g_saves = 0;
static std::vector<std::string> g_enqueued;
static const uint32_t kEpoch = 1794000000u;

void saveConfiguration() { g_saves++; }
uint32_t getEventTimestamp() { return kEpoch; }
String getNodeId() { return String("AH01"); }
static int g_blocks = 0;
void *cacheHeapAlloc(size_t bytes) { g_blocks++; return malloc(bytes); }
void cacheHeapRelease(void *p) { g_blocks--; free(p); }
static uint32_t g_queueDepth = 0;
uint32_t meshTxQueueDepth() { return g_queueDepth; }
bool meshEnqueue(const String &msg, bool) {
    g_enqueued.push_back(msg.s);
    return true;
}

enum SendReply { REPLY_OK, REPLY_ERR, REPLY_NONE };
static SendReply g_sendReply = REPLY_OK;

static void radio(const std::vector<uint8_t> &f) {
    switch (f[0]) {
    case 0x01: {
        std::vector<uint8_t> self(58, 0);
        self[0] = 0x05;
        const char *name = "8CF27974";
        self.insert(self.end(), name, name + strlen(name));
        Serial1.reply(self);
        break;
    }
    case 0x05:
        Serial1.reply({0x09, 1, 2, 3, 4});
        break;
    case 0x0A:
        Serial1.reply({0x0A});
        break;
    case 0x03:
        if (g_sendReply == REPLY_OK) Serial1.reply({0x00});
        else if (g_sendReply == REPLY_ERR) Serial1.reply({0x01, 0x02});
        break;
    }
}

static std::vector<std::string> pump() {
    while (Serial1.available()) {
        const uint8_t c = (uint8_t)Serial1.read();
        if (g_meshcoreTransport) meshcoreFeedByte(c);
        else meshcoreSniffByte(c);
    }
    std::vector<std::string> out;
    String t;
    while (meshcoreNextText(t)) out.push_back(t.s);
    return out;
}

static std::vector<std::string> sentTexts() {
    std::vector<std::string> out;
    for (auto &f : Serial1.frames)
        if (f[0] == 0x03) out.push_back(std::string(f.begin() + 7, f.end()));
    return out;
}

static bool wroteSyncNext() {
    for (auto &f : Serial1.frames)
        if (f.size() == 1 && f[0] == 0x0A) return true;
    return false;
}

static std::vector<uint8_t> channelMsg(uint8_t code, uint8_t ch, const char *text) {
    std::vector<uint8_t> f;
    if (code == 0x08) f = {0x08, ch, 0xFF, 0, 1, 2, 3, 4};
    else f = {0x11, 0, 0, 0, ch, 0xFF, 0, 1, 2, 3, 4};
    f.insert(f.end(), text, text + strlen(text));
    return f;
}

int main() {
    Serial1.onFrame = radio;

    meshcoreSetTransport(true);
    assert(g_meshcoreTransport && prefs.bools["meshcoreTx"] && g_saves == 1);
    assert(Serial1.frames.size() == 2);
    assert(Serial1.frames[0][0] == 0x01 && Serial1.frames[0].size() == 18);
    assert(memcmp(Serial1.frames[0].data() + 8, "AntiHunter", 10) == 0);
    assert(Serial1.frames[1] == std::vector<uint8_t>({0x0A}));
    assert(pump().empty());
    assert(meshcoreTextCap() == 150);
    printf("handshake + SELF_INFO cap 150: ok\n");

    Serial1.frames.clear();
    g_sendReply = REPLY_OK;
    meshcoreWriteText(String("AH01: STATUS: Mode:WiFi"));
    assert(Serial1.frames.size() == 2 && Serial1.frames[0] == std::vector<uint8_t>({0x05}));
    const std::vector<uint8_t> &s = Serial1.frames[1];
    assert(s[0] == 0x03 && s[1] == 0 && s[2] == 0);
    uint32_t ts = s[3] | (s[4] << 8) | (s[5] << 16) | ((uint32_t)s[6] << 24);
    assert(ts == kEpoch);
    assert(sentTexts() == std::vector<std::string>({"AH01: STATUS: Mode:WiFi"}));
    assert(g_enqueued.empty());
    printf("resync then channel-0 send, OK: ok\n");

    g_sendReply = REPLY_ERR;
    meshcoreWriteText(String("AH01: ALERT one"));
    assert(g_enqueued == std::vector<std::string>({"AH01: ALERT one"}));
    meshcoreWriteText(String(g_enqueued[0].c_str()));
    assert(g_enqueued.size() == 1);
    printf("ERR re-queues once, second ERR drops: ok\n");

    meshcoreWriteText(String("AH01: ALERT two"));
    assert(g_enqueued.size() == 2 && g_enqueued[1] == "AH01: ALERT two");
    g_sendReply = REPLY_OK;
    meshcoreWriteText(String("AH01: ALERT two"));
    g_sendReply = REPLY_ERR;
    meshcoreWriteText(String("AH01: ALERT two"));
    assert(g_enqueued.size() == 3);
    printf("OK clears the retry slot: ok\n");

    meshcoreWriteText(String("AH01: ALERT three"));
    assert(g_enqueued.size() == 4);
    g_fakeMillis += 600001;
    meshcoreWriteText(String("AH01: ALERT three"));
    assert(g_enqueued.size() == 5);
    printf("retry hold expires after 600 s: ok\n");

    g_sendReply = REPLY_NONE;
    uint32_t t0 = g_fakeMillis;
    meshcoreWriteText(String("AH01: lost"));
    assert(g_fakeMillis - t0 >= 1000 && g_enqueued.size() == 5);
    Serial1.frames.clear();
    t0 = g_fakeMillis;
    meshcoreWriteText(String("AH01: next"));
    assert(g_fakeMillis == t0);
    assert(sentTexts() == std::vector<std::string>({"AH01: next"}));
    printf("reply timeout -> fire-and-forget: ok\n");

    Serial1.reply({0x0A});
    pump();
    g_sendReply = REPLY_OK;
    std::string body;
    for (int i = 0; i < 40; i++) body += "word" + std::to_string(i) + " ";
    body.pop_back();
    std::string msg = "AH01: " + body;
    Serial1.frames.clear();
    meshcoreWriteText(String(msg.c_str()));
    std::vector<std::string> parts = sentTexts();
    assert(parts.size() >= 2);
    std::string joined;
    for (size_t i = 0; i < parts.size(); i++) {
        const bool last = i + 1 == parts.size();
        assert(parts[i].size() <= 150);
        assert(parts[i].compare(0, 6, "AH01: ") == 0);
        const bool marked = parts[i].size() >= 2 && parts[i].compare(parts[i].size() - 2, 2, " +") == 0;
        assert(marked == !last);
        joined += (i ? " " : "") + parts[i].substr(6, parts[i].size() - 6 - (marked ? 2 : 0));
    }
    assert(joined == body);
    printf("split at 150 on spaces, continuation re-prefixed and marked \" +\": ok (%zu parts)\n", parts.size());

    Serial1.frames.clear();
    meshcoreWriteText(String("AH01: line one\nline two"));
    assert(sentTexts() == std::vector<std::string>({"AH01: line one\nline two"}));
    std::string lines = "AH01: ";
    for (int i = 0; i < 12; i++) lines += "row" + std::to_string(i) + " abcdefghij\n";
    lines.pop_back();
    Serial1.frames.clear();
    meshcoreWriteText(String(lines.c_str()));
    parts = sentTexts();
    assert(parts.size() >= 2);
    for (const auto &pt : parts) {
        assert(pt.size() <= 150);
        assert(pt.compare(pt.size() - 2, 2, " +") != 0);
    }
    printf("newline cuts carry no marker: ok (%zu parts)\n", parts.size());

    Serial1.frames.clear();
    Serial1.reply(channelMsg(0x08, 0, "8CF27974: @AH01 STATUS"));
    assert(pump() == std::vector<std::string>({"@AH01 STATUS"}));
    assert(wroteSyncNext());
    Serial1.frames.clear();
    Serial1.reply(channelMsg(0x08, 1, "8CF27974: @AH01 STATUS"));
    assert(pump().empty() && wroteSyncNext());
    Serial1.frames.clear();
    Serial1.reply(channelMsg(0x11, 0, "radio: @ALL STOP"));
    assert(pump() == std::vector<std::string>({"@ALL STOP"}));
    Serial1.frames.clear();
    Serial1.reply({0x83});
    assert(pump().empty() && wroteSyncNext());
    Serial1.frames.clear();
    Serial1.reply({0x88, 1, 2, 3});
    assert(pump().empty() && !wroteSyncNext());
    printf("inbound ch0 v1/v3 decode, other channel ignored, 0x83 sync, 0x88 skipped: ok\n");

    Serial1.frames.clear();
    Serial.tx.clear();
    const uint8_t appStart[] = {0x0B, 0x00, 0x01, 3, 0, 0, 0, 0, 0, 0, 'c', 'l', 'i'};
    Serial.rx.insert(Serial.rx.end(), appStart, appStart + sizeof(appStart));
    t0 = g_fakeMillis;
    const uint8_t first = 0x3C;
    meshcoreBridge(&first, 1);
    assert(g_fakeMillis - t0 >= 10000 && Serial.rx.empty());
    assert(Serial1.frames.size() == 1 && Serial1.frames[0].size() == 11 && Serial1.frames[0][0] == 0x01);
    assert(Serial.tx.size() == 3 + 66 && Serial.tx[0] == 0x3E && Serial.tx[1] == 66 && Serial.tx[3] == 0x05);
    assert(pump().empty());
    Serial1.frames.clear();
    meshcoreWriteText(String("AH01: after bridge"));
    assert(Serial1.frames.size() >= 3 && Serial1.frames[0][0] == 0x01 && Serial1.frames[1][0] == 0x0A);
    assert(sentTexts() == std::vector<std::string>({"AH01: after bridge"}));
    printf("USB bridge forwards both ways, exits after 10 s idle, link re-handshakes: ok\n");

    auto tickFor = [](uint32_t ms) {
        const uint32_t end = g_fakeMillis + ms;
        while ((int32_t)(g_fakeMillis - end) < 0) {
            pump();
            meshcoreAutoTick();
            g_fakeMillis += 100;
        }
    };
    auto appStarts = []() {
        int n = 0;
        for (auto &f : Serial1.frames)
            if (f[0] == 0x01) n++;
        return n;
    };

    auto rxText = [](const char *t) { Serial1.rx.insert(Serial1.rx.end(), t, t + strlen(t)); };

    Serial1.onFrame = nullptr;
    Serial1.rx.clear();
    Serial1.frames.clear();
    meshcoreSetTransport(true);
    tickFor(5000);
    assert(g_meshcoreTransport);
    tickFor(600000);
    assert(!g_meshcoreTransport && !prefs.bools["meshcoreTx"] && Serial1.frames.size() == 3 && appStarts() == 1);
    printf("saved MeshCore, radio never answers -> asked twice, then Meshtastic: ok\n");

    prefs.bools["meshcoreTx"] = true;
    meshcoreLoadPref();
    Serial1.frames.clear();
    tickFor(600000);
    assert(g_meshcoreTransport && Serial1.frames.empty());
    printf("saved MeshCore after a reboot, nothing sent yet -> stays MeshCore, writes nothing: ok\n");

    meshcoreSetTransport(true);
    rxText("\r\nc5ah: AH29: STATUS: Mode:WiFi\r\n");
    tickFor(500);
    assert(!g_meshcoreTransport && !prefs.bools["meshcoreTx"]);
    printf("saved MeshCore, Meshtastic text from a node -> Meshtastic: ok\n");

    meshcoreSetTransport(true);
    rxText("\r\nMeshCore v1.7 started: ok\r\nhello: world\r\nab: AH290000: x\r\n");
    tickFor(500);
    assert(g_meshcoreTransport);
    printf("saved MeshCore, other text lines -> stays MeshCore: ok\n");

    Serial1.onFrame = radio;
    meshcoreSetTransport(true);
    tickFor(2000);
    rxText("\r\nc5ah: AH29: STATUS\r\n");
    tickFor(500);
    assert(g_meshcoreTransport && prefs.bools["meshcoreTx"]);
    printf("saved MeshCore, MeshCore radio answered -> text never switches it: ok\n");

    meshcoreSetTransport(false);
    Serial1.frames.clear();
    tickFor(600000);
    assert(!g_meshcoreTransport && Serial1.frames.empty());
    printf("saved Meshtastic -> never writes a MeshCore frame: ok\n");

    rxText("\r\nc5ah: AH29: STATUS\r\nab: 5 > 3 > 1\r\n>\r\n> quoted: \xE2\x86\x92 \xC2\x83\xC2\x88 >\xC2\x83\r\n>>>>\r\n");
    for (int c = 1; c < 256; c++) {
        const uint8_t line[] = {'>', (uint8_t)c, (uint8_t)c, 0x83, 0x88, '\r', '\n'};
        Serial1.rx.insert(Serial1.rx.end(), line, line + sizeof(line));
    }
    tickFor(5000);
    assert(!g_meshcoreTransport && Serial1.frames.empty());
    printf("saved Meshtastic, any text without a zero byte -> stays Meshtastic, writes nothing: ok\n");

    std::vector<uint8_t> heard(40, 0x11);
    heard[0] = 0x88;
    Serial1.reply(heard);
    Serial1.reply({0x05, 1, 2, 3});
    tickFor(600000);
    assert(!g_meshcoreTransport && Serial1.frames.empty());
    printf("saved Meshtastic, a single MeshCore frame -> no switch yet, writes nothing: ok\n");

    std::vector<std::vector<uint8_t>> waiting;
    Serial1.onFrame = [&waiting](const std::vector<uint8_t> &f) {
        if (f[0] == 0x0A && !waiting.empty()) {
            Serial1.reply(waiting.front());
            waiting.erase(waiting.begin());
            return;
        }
        radio(f);
    };
    meshcoreSetTransport(false);
    Serial1.frames.clear();
    waiting.push_back(channelMsg(0x08, 0, "phone: @AH01 STATUS"));
    rxText("half a line ");
    Serial1.reply(heard);
    Serial1.reply({0x83});
    std::vector<std::string> got;
    for (int i = 0; i < 20; i++) {
        for (auto &t : pump()) got.push_back(t);
        meshcoreAutoTick();
        g_fakeMillis += 100;
    }
    assert(g_meshcoreTransport && prefs.bools["meshcoreTx"]);
    assert(appStarts() == 1);
    assert(got == std::vector<std::string>({"@AH01 STATUS"}));
    printf("saved Meshtastic, MeshCore radio hears one message -> MeshCore, and that message is read: ok\n");

    rxText("\r\nc5ah: AH29: STATUS\r\n");
    tickFor(500);
    assert(g_meshcoreTransport);
    printf("found MeshCore radio -> text never switches it back: ok\n");

    const std::string line = "AH01: STATUS: Mode:WiFi";
    auto fresh = [&]() {
        meshcoreSetTransport(false);
        rxText("\r\nab: AH02: hello\r\n");
        tickFor(20000);
        assert(g_blocks == 0);
        prefs.bools["meshcoreTx"] = false;
        prefs.bools["meshtHeard"] = false;
        meshcoreLoadPref();
        Serial1.rx.clear();
        Serial1.tx.clear();
        Serial1.frames.clear();
        Serial1.text.clear();
        g_enqueued.clear();
    };

    Serial1.onFrame = radio;
    fresh();
    meshcoreWriteLine(String(line.c_str()), 233);
    tickFor(1000);
    assert(g_meshcoreTransport && prefs.bools["meshcoreTx"]);
    assert(g_enqueued == std::vector<std::string>({line}));
    meshcoreWriteText(String(g_enqueued[0].c_str()));
    assert(sentTexts() == std::vector<std::string>({line}));
    tickFor(1000);
    assert(g_blocks == 0 && g_enqueued.size() == 1);
    printf("new MeshCore group, first message ever -> found at once, and that message is sent: ok\n");

    Serial1.onFrame = nullptr;
    fresh();
    std::string want;
    for (int i = 0; i < 50; i++) {
        meshcoreWriteLine(String(line.c_str()), 233);
        want += line + "\r\n";
        tickFor(60000);
    }
    assert(Serial1.text == want);
    assert(Serial1.frames == std::vector<std::vector<uint8_t>>({{0x05}, {0x05}}));
    assert(!g_meshcoreTransport && g_enqueued.empty());
    meshcoreSetTransport(false);
    tickFor(10000);
    assert(g_enqueued.empty());
    printf("setting the type the radio already has -> nothing is sent twice: ok\n");
    printf("new lone Meshtastic node -> 50 messages unchanged, 4 bytes after two of them, no extra message: ok\n");

    auto restart = [&]() {
        meshcoreLoadPref();
        Serial1.frames.clear();
        Serial1.text.clear();
        g_enqueued.clear();
    };
    fresh();
    rxText("\r\nc5ah: AH29: STATUS\r\n");
    tickFor(1000);
    assert(prefs.bools["meshtHeard"]);
    restart();
    meshcoreWriteLine(String(line.c_str()), 233);
    tickFor(119000);
    assert(Serial1.frames.empty());
    rxText("\r\nc5ah: AH29: STATUS\r\n");
    tickFor(1000);
    meshcoreWriteLine(String(line.c_str()), 233);
    assert(Serial1.frames.empty() && g_blocks == 0 && g_enqueued.empty());
    printf("Meshtastic node in a group, after a reboot -> nothing added to any message: ok\n");

    restart();
    std::vector<std::string> sent;
    for (int i = 0; i < 5; i++) {
        sent.push_back("AH01: ALERT " + std::to_string(i));
        meshcoreWriteLine(String(sent.back().c_str()), 233);
        tickFor(10000);
    }
    meshcoreWriteLine(String("AH01: @AH02 STOP"), 233);
    meshcoreWriteLine(String("AH01: ROW 1\r\nAH01: ROW 2"), 233);
    sent.push_back("AH01: ROW 1");
    sent.push_back("AH01: ROW 2");
    tickFor(120000);
    assert(Serial1.frames.empty());
    Serial1.onFrame = radio;
    sent.push_back("AH01: ALERT last");
    meshcoreWriteLine(String(sent.back().c_str()), 233);
    g_queueDepth = 8;
    tickFor(5000);
    assert(g_meshcoreTransport && !prefs.bools["meshtHeard"] && g_enqueued.empty());
    g_queueDepth = 0;
    tickFor(5000);
    assert(g_enqueued == sent && g_blocks == 0);
    printf("Meshtastic radio reflashed to MeshCore -> every message kept and sent in order, old commands left out: ok\n");

    Serial1.onFrame = nullptr;
    fresh();
    prefs.bools["meshcoreTx"] = true;
    restart();
    meshcoreWriteText(String("AH01: ALERT one"));
    meshcoreWriteText(String("AH01: ALERT two"));
    tickFor(10000);
    assert(!g_meshcoreTransport);
    assert(g_enqueued == std::vector<std::string>({"AH01: ALERT one", "AH01: ALERT two"}));
    printf("MeshCore radio reflashed to Meshtastic -> back to Meshtastic, messages sent again: ok\n");

    fresh();
    for (int i = 0; i < 300; i++) meshcoreWriteLine(String(("AH01: N" + std::to_string(i)).c_str()), 233);
    Serial1.onFrame = radio;
    Serial1.reply({0x09, 1, 2, 3, 4});
    tickFor(20000);
    assert(g_enqueued.size() == 128 && g_enqueued.front() == "AH01: N172" && g_enqueued.back() == "AH01: N299");
    printf("300 messages before the radio answers -> the last 128 are sent: ok\n");
    Serial1.onFrame = nullptr;

    fresh();
    rxText("\r\nc5ah: AH29: STATUS\r\n");
    tickFor(600000);
    for (int i = 0; i < 50; i++) {
        meshcoreWriteLine(String(line.c_str()), 233);
        tickFor(60000);
    }
    assert(Serial1.text == want && Serial1.frames.empty() && !g_meshcoreTransport);
    printf("Meshtastic node that heard anyone -> writes only its messages: ok\n");

    fresh();
    tickFor(120000);
    meshcoreWriteLine(String(line.c_str()), line.size() + 5);
    meshcoreWriteLine(String("AH01: SSID <hidden>"), 233);
    assert(Serial1.frames.empty() && Serial1.tx.size() + Serial1.text.size() == line.size() + 2 + 21);
    printf("no room in the packet, or a '<' in the text -> nothing added: ok\n");

    fresh();
    tickFor(120000);
    meshcoreWriteLine(String(line.c_str()), line.size() + 5);
    assert(Serial1.frames.empty());
    meshcoreWriteLine(String(line.c_str()), 233);
    assert(Serial1.frames == std::vector<std::vector<uint8_t>>({{0x05}}));
    printf("no room in the packet -> asks with the next message: ok\n");

    fresh();
    std::vector<uint8_t> letters(40, 'a');
    letters[0] = 0x88;
    letters[20] = '\n';
    Serial1.reply(letters);
    tickFor(120000);
    Serial1.onFrame = radio;
    meshcoreWriteLine(String(line.c_str()), 233);
    tickFor(1000);
    assert(g_meshcoreTransport);
    printf("letters inside a MeshCore frame are not taken for Meshtastic text: ok\n");

    Serial1.onFrame = nullptr;
    fresh();
    tickFor(120000);
    meshcoreWriteLine(String(line.c_str()), 233);
    tickFor(10000);
    assert(!g_meshcoreTransport);
    Serial1.onFrame = radio;
    Serial1.reply({0x09, 1, 2, 3, 4});
    tickFor(1000);
    assert(g_meshcoreTransport && g_enqueued == std::vector<std::string>({line}));
    printf("MeshCore radio answers after 10 s -> found, and the message is sent again: ok\n");
    Serial1.onFrame = nullptr;

    fresh();
    const int saves = g_saves;
    for (int i = 0; i < 100; i++) {
        Serial1.reply(heard);
        Serial1.reply({0x83});
        tickFor(10000);
    }
    assert(g_meshcoreTransport && g_saves == saves + 1);
    printf("MeshCore radio that sends frames but does not answer yet -> switched and saved once, never back and forth: ok\n");

    printf("meshcore_link: all tests passed\n");
    return 0;
}
