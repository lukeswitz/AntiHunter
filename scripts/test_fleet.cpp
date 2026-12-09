// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <string>
#include <vector>

#include "fleet_relay.h"

static const char *g_self = "AH09";
static uint32_t g_rand = 0;
static size_t g_cap = 230;
static std::vector<std::string> g_expected;

static uint32_t rnd() { return g_rand; }
static void selfId(char out[fleet::kIdLen]) { snprintf(out, fleet::kIdLen, "%s", g_self); }
static size_t cap() { return g_cap; }
static size_t expected(char out[][fleet::kIdLen], size_t max, uint32_t) {
    size_t n = 0;
    for (const std::string &s : g_expected) {
        if (n == max) break;
        snprintf(out[n++], fleet::kIdLen, "%s", s.c_str());
    }
    return n;
}

static fleet::State g_state;

static void reset(std::vector<std::string> exp = {}) {
    g_expected = exp;
    g_cap = 230;
    g_rand = 0;
    fleet::begin(&g_state, fleet::Hooks{rnd, selfId, cap, expected});
}

static std::string next(uint32_t now, bool ok = true) {
    char buf[300];
    int h = fleet::nextLine(buf, sizeof(buf), now);
    if (h < 0) return "";
    fleet::sendResult(h, ok, now);
    return buf;
}

struct Relayed {
    std::string tag;
    std::string target;
    std::string cmd;
    uint8_t hops;
};

static Relayed parse(const std::string &line) {
    size_t p = line.find(": ");
    assert(p != std::string::npos);
    char tag[fleet::kTagLen], tgt[fleet::kIdLen], cmd[fleet::kCmdLen];
    uint8_t hops = 0;
    [[maybe_unused]] const bool parsed = fleet::parseFleetCmd(line.c_str() + p + 2, tag, hops, tgt, cmd, sizeof(cmd));
    assert(parsed);
    return Relayed{tag, tgt, cmd, hops};
}

static std::string tagFor(const char *origin, const char *target, const char *cmd) {
    reset({"AH77"});
    fleet::onCommand(origin, target, cmd, nullptr, 0, 1000);
    std::string line = next(20000);
    assert(!line.empty());
    return parse(line).tag;
}

static void testRunOnce() {
    const std::string tag = tagFor("AH01", "ALL", "DEVICE_SCAN_START:0:300");
    assert(tag.rfind("AH01-", 0) == 0 && tag.size() == 9);

    reset();
    [[maybe_unused]] const bool run1 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 1000);
    assert(run1);
    [[maybe_unused]] const bool run2 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", tag.c_str(), 1, 9000);
    assert(!run2);
    [[maybe_unused]] const bool run3 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:240", tag.c_str(), 1, 70000);
    assert(!run3);
    [[maybe_unused]] const bool run4 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 30000);
    assert(run4);
    [[maybe_unused]] const bool run5 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", tag.c_str(), 1, 35000);
    assert(!run5);
    [[maybe_unused]] const bool run6 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 400000);
    assert(run6);

    reset();
    [[maybe_unused]] const bool run7 = fleet::onCommand("", "ALL", "DEVICE_SCAN_START:0:300", tag.c_str(), 1, 1000);
    assert(run7);
    [[maybe_unused]] const bool run8 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 3000);
    assert(!run8);
    [[maybe_unused]] const bool run9 = fleet::onCommand("", "ALL", "DEVICE_SCAN_START:0:300", tag.c_str(), 2, 5000);
    assert(!run9);

    reset();
    [[maybe_unused]] const bool stop1 = fleet::onCommand("AH01", "ALL", "STOP", nullptr, 0, 1000);
    assert(stop1);
    [[maybe_unused]] const bool stop2 = fleet::onCommand("AH02", "ALL", "STOP", nullptr, 0, 2000);
    assert(stop2);
}

static void testRelayAll() {
    reset({"AH02", "AH03"});
    [[maybe_unused]] const bool started = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 1000);
    assert(started);
    fleet::onReply("AH02", "DEVICE_SCAN_ACK:STARTED", false, 2000);
    [[maybe_unused]] const std::string early = next(4000);
    assert(early.empty());
    std::string line = next(11000);
    Relayed r = parse(line);
    assert(line.rfind("AH09: FLEET_CMD:AH01-", 0) == 0);
    assert(r.target == "ALL" && r.cmd == "DEVICE_SCAN_START:0:300" && r.hops == 1);
    [[maybe_unused]] const std::string late = next(30000);
    assert(late.empty());

    reset({"AH02", "AH03", "AH01"});
    [[maybe_unused]] const bool started2 = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 1000);
    assert(started2);
    fleet::onReply("AH02", "DEVICE_SCAN_ACK:STARTED", false, 2000);
    fleet::onReply("AH03", "DEVICE_SCAN_ACK:BUSY", false, 2500);
    [[maybe_unused]] const std::string quiet = next(11000);
    assert(quiet.empty());
}

static void testRelaySuppressed() {
    const std::string tag = tagFor("AH01", "ALL", "STOP");
    reset({"AH03"});
    [[maybe_unused]] const bool issued = fleet::onCommand("AH01", "ALL", "STOP", nullptr, 0, 1000);
    assert(issued);
    [[maybe_unused]] const bool suppressed = fleet::onCommand("", "ALL", "STOP", tag.c_str(), 1, 3000);
    assert(!suppressed);
    fleet::onReply("AH03", "STOP_ACK:OK", false, 5000);
    [[maybe_unused]] const std::string quiet = next(30000);
    assert(quiet.empty());

    reset({"AH03"});
    [[maybe_unused]] const bool issued2 = fleet::onCommand("AH01", "ALL", "STOP", nullptr, 0, 1000);
    assert(issued2);
    [[maybe_unused]] const bool suppressed2 = fleet::onCommand("", "ALL", "STOP", tag.c_str(), 1, 3000);
    assert(!suppressed2);
    [[maybe_unused]] const std::string none = next(10000);
    assert(none.empty());
    [[maybe_unused]] const std::string relayed = next(11000);
    assert(parse(relayed).cmd == "STOP");
}

static void testRelayTarget() {
    reset();
    [[maybe_unused]] const bool local = fleet::onCommand("AH01", "AH05", "STATUS", nullptr, 0, 1000);
    assert(!local);
    std::string line = next(11000);
    assert(parse(line).target == "AH05" && parse(line).cmd == "STATUS");
    fleet::onReply("AH05", "STATUS: Mode:WiFi Scan:IDLE Hits:0", false, 13000);
    line = next(16000);
    assert(line == "AH09: AH05: STATUS: Mode:WiFi Scan:IDLE Hits:0");
    fleet::onReply("AH05", "STATUS: Mode:WiFi Scan:IDLE Hits:0", true, 17000);
    [[maybe_unused]] const std::string quiet = next(20000);
    assert(quiet.empty());

    reset();
    [[maybe_unused]] const bool local2 = fleet::onCommand("AH01", "AH05", "STATUS", nullptr, 0, 1000);
    assert(!local2);
    fleet::onReply("AH05", "STATUS: Mode:WiFi", false, 2000);
    [[maybe_unused]] const std::string quiet2 = next(11000);
    assert(quiet2.empty());
}

static void testReplyCap() {
    reset();
    g_cap = 40;
    [[maybe_unused]] const bool local = fleet::onCommand("AH01", "AH05", "STATUS", nullptr, 0, 1000);
    assert(!local);
    [[maybe_unused]] const std::string first = next(11000);
    assert(parse(first).target == "AH05");
    fleet::onReply("AH05", "STATUS: Mode:WiFi Scan:IDLE Hits:0 Temp:40.0C", false, 12000);
    std::string line = next(15000);
    assert(!line.empty() && line.size() <= 40);
    assert(line.rfind("AH09: AH05: STATUS:", 0) == 0);
}

static void testNoStaleReplay() {
    reset({"AH02"});
    [[maybe_unused]] const bool started = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 1000);
    assert(started);
    fleet::onReply("AH02", "DEVICE_SCAN_ACK:STARTED", false, 2000);
    [[maybe_unused]] const std::string quiet = next(20000);
    assert(quiet.empty());
    fleet::onReply("AH04", "STARTUP: System initialized", false, 61000);
    [[maybe_unused]] const std::string quiet2 = next(120000);
    assert(quiet2.empty());
    reset();
    fleet::onSent("ALL", "DEVICE_SCAN_START:0:300", 1000);
    fleet::onReply("AH29", "STARTUP: System initialized", false, 30000);
    [[maybe_unused]] const std::string quiet3 = next(60000);
    assert(quiet3.empty());
}

static void testMissedCommand() {
    reset();
    fleet::onReply("AH02", "DEVICE_SCAN_ACK:STARTED", false, 1000);
    [[maybe_unused]] const std::string quiet = next(10000);
    assert(quiet.empty());
    fleet::onReply("AH03", "DEVICE_SCAN_ACK:STARTED", false, 2000);
    std::string line = next(9000);
    assert(line == "@AH03 FLEET_WHAT:DEVICE_SCAN_ACK");
    fleet::onReply("AH04", "DEVICE_SCAN_ACK:STARTED", false, 9500);
    [[maybe_unused]] const std::string quiet2 = next(20000);
    assert(quiet2.empty());

    reset();
    fleet::onReply("AH02", "STOP_ACK:OK", false, 1000);
    fleet::onReply("AH03", "STOP_ACK:OK", false, 2000);
    [[maybe_unused]] const bool whatRelayed = fleet::onCommand("", "AH03", "FLEET_WHAT:STOP_ACK", nullptr, 0, 3000);
    assert(!whatRelayed);
    [[maybe_unused]] const std::string quiet3 = next(10000);
    assert(quiet3.empty());

    reset();
    fleet::onReply("AH02", "STATUS: Mode:WiFi", false, 1000);
    fleet::onReply("AH03", "STATUS: Mode:WiFi", false, 2000);
    [[maybe_unused]] const std::string quiet4 = next(10000);
    assert(quiet4.empty());
}

static void testAnswerWhat() {
    reset();
    [[maybe_unused]] const bool started = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 1000);
    assert(started);
    [[maybe_unused]] const std::string quiet = next(11000);
    assert(quiet.empty());
    fleet::onWhat("DEVICE_SCAN_ACK", 61000);
    std::string line = next(65000);
    assert(parse(line).cmd == "DEVICE_SCAN_START:0:236");
    fleet::onWhat("STOP_ACK", 70000);
    [[maybe_unused]] const std::string quiet2 = next(80000);
    assert(quiet2.empty());
}

static void testHasOrigin() {
    struct Case {
        const char *line;
        bool radioPrefix;
        bool want;
    };
    const Case cases[] = {
        {"c5ah: AH29: @AH68 X", true, true},
        {"???: AH68: @AH29 X", true, true},
        {"c5ah: @AH68 X", true, false},
        {"AHCC: @AH68 X", true, false},
        {"c5ah: AH29: STATUS", true, false},
        {"AH68: @AH29 X", false, true},
        {"@AH29 X", false, false},
        {"AH68: STATUS", false, false},
    };
    for (const Case &c : cases) {
        const bool got = fleet::hasOrigin(c.line, c.radioPrefix);
        printf("hasOrigin(\"%s\", radioPrefix=%d) = %d want %d %s\n", c.line, (int)c.radioPrefix, (int)got, (int)c.want,
               got == c.want ? "ok" : "FAIL");
        assert(got == c.want);
    }
}

static std::vector<std::string> radioLines(const char *bytes) {
    std::vector<std::string> out;
    fleet::RxFrame f{3, {0}};
    std::string buf;
    for (const char *c = bytes; *c; c++) {
        if (*c == '\r' || *c == '\n') {
            const char *pre = fleet::rxFrame(f, buf.c_str());
            if (!buf.empty()) out.push_back(pre ? std::string(pre) + buf : buf);
            buf.clear();
        } else {
            buf += *c;
        }
    }
    return out;
}

static void testRxFrame() {
    const std::vector<std::string> got = radioLines(
        "\r\nc5ah: AH29: GPS: LOCKED\r\nAH29: @AH68 DEVICE_SCAN_START:2:60\r\nAH29: FLEET_RADIO:AH68:s3ah\r\n\r\n"
        "\r\nc5ah: AH29: DEVICE:AA:BB:CC:DD:EE:FF W -70 C6\r\nAABBCCDDEE01 B -71\r\n\r\n"
        "\r\nbob: @AH68 STATUS\r\n\r\n");
    const std::vector<std::string> want = {
        "c5ah: AH29: GPS: LOCKED",
        "c5ah: AH29: @AH68 DEVICE_SCAN_START:2:60",
        "c5ah: AH29: FLEET_RADIO:AH68:s3ah",
        "c5ah: AH29: DEVICE:AA:BB:CC:DD:EE:FF W -70 C6",
        "AABBCCDDEE01 B -71",
        "bob: @AH68 STATUS",
    };
    for (size_t i = 0; i < want.size(); i++) {
        const std::string g = i < got.size() ? got[i] : "(none)";
        printf("rxFrame line %zu = \"%s\" want \"%s\" %s\n", i, g.c_str(), want[i].c_str(), g == want[i] ? "ok" : "FAIL");
    }
    assert(got == want);
    assert(fleet::hasOrigin(got[1].c_str(), true));
    assert(!fleet::hasOrigin(got[5].c_str(), true));
}

static void testParseFleetCmd() {
    char tag[fleet::kTagLen], tgt[fleet::kIdLen], cmd[fleet::kCmdLen];
    uint8_t hops = 0;
    [[maybe_unused]] const bool parsed = fleet::parseFleetCmd("FLEET_CMD:AH01-3fa2:2:@ALL DEVICE_SCAN_START:0:300", tag, hops, tgt, cmd, sizeof(cmd));
    assert(parsed);
    assert(strcmp(tag, "AH01-3fa2") == 0 && hops == 2 && strcmp(tgt, "ALL") == 0);
    assert(strcmp(cmd, "DEVICE_SCAN_START:0:300") == 0);
    assert(!fleet::parseFleetCmd("FLEET_CMD:AH01-3fa2:2:ALL STOP", tag, hops, tgt, cmd, sizeof(cmd)));
    assert(!fleet::parseFleetCmd("FLEET_CMD::2:@ALL STOP", tag, hops, tgt, cmd, sizeof(cmd)));
    assert(!fleet::parseFleetCmd("FLEET_CMD:AH01-3fa2:2:@ALL", tag, hops, tgt, cmd, sizeof(cmd)));
}

static void testHopsLimit() {
    reset({"AH03"});
    [[maybe_unused]] const bool capped = fleet::onCommand("", "ALL", "STOP", "AH01-000a", fleet::kMaxHops, 1000);
    assert(capped);
    [[maybe_unused]] const std::string none = next(20000);
    assert(none.empty());
    reset({"AH03"});
    [[maybe_unused]] const bool relayed = fleet::onCommand("", "ALL", "STOP", "AH01-000b", 2, 1000);
    assert(relayed);
    [[maybe_unused]] const std::string hop = next(20000);
    assert(hop == "AH09: FLEET_CMD:AH01-000b:3:@ALL STOP");
}

static void testSelfTargetAndNonRelayable() {
    reset();
    [[maybe_unused]] const bool self = fleet::onCommand("AH01", "AH09", "STATUS", nullptr, 0, 1000);
    assert(self);
    [[maybe_unused]] const std::string selfOut = next(20000);
    assert(selfOut.empty());
    [[maybe_unused]] const bool sentinel = fleet::onCommand("AH01", "ALL", "SENTINEL_ON", nullptr, 0, 1000);
    assert(sentinel);
    [[maybe_unused]] const bool sentinelRelay = fleet::onCommand("", "ALL", "SENTINEL_ON", "AH01-000d", 1, 1000);
    assert(!sentinelRelay);
    [[maybe_unused]] const bool sentinelTarget = fleet::onCommand("AH01", "AH05", "SENTINEL_ON", nullptr, 0, 1000);
    assert(!sentinelTarget);
    [[maybe_unused]] const std::string quiet = next(30000);
    assert(quiet.empty());
}

static void testSentNotRelayedByOrigin() {
    reset({"AH02"});
    fleet::onSent("ALL", "STOP", 1000);
    [[maybe_unused]] const std::string quiet = next(20000);
    assert(quiet.empty());
    fleet::onReply("AH02", "STOP_ACK:OK", false, 2000);
    const std::string tag = tagFor("AH09", "ALL", "STOP");
    reset({"AH02"});
    fleet::onSent("ALL", "STOP", 1000);
    [[maybe_unused]] const bool echoed = fleet::onCommand("", "ALL", "STOP", tag.c_str(), 1, 12000);
    assert(!echoed);
    [[maybe_unused]] const std::string quiet2 = next(40000);
    assert(quiet2.empty());
}

static void testSendRetry() {
    reset();
    [[maybe_unused]] const bool local = fleet::onCommand("AH01", "AH05", "STATUS", nullptr, 0, 1000);
    assert(!local);
    std::string first = next(11000, false);
    assert(parse(first).target == "AH05");
    [[maybe_unused]] const std::string quiet = next(12000);
    assert(quiet.empty());
    [[maybe_unused]] const std::string again = next(16000);
    assert(again == first);
}

static void testJson() {
    reset();
    [[maybe_unused]] const bool added = fleet::onCommand("AH01", "ALL", "SCHED_ADD:2026-11-20T08:00|0|/drone|secs=60", nullptr, 0, 1000);
    assert(added);
    fleet::onReply("AH02", "SCHED_ACK:OK", false, 2000);
    char buf[2048];
    size_t n = fleet::json(buf, sizeof(buf), 3000);
    assert(n > 0 && buf[0] == '[' && buf[n - 1] == ']');
    assert(strstr(buf, "\"tag\":\"AH01-"));
    assert(strstr(buf, "\"answered\":[\"AH02\"]"));
    assert(fleet::relayable("SCHED_ADD:x") && !fleet::relayable("SENTINEL_ON"));
    assert(strcmp(fleet::replyPrefixOf("DEVICE_SCAN_ACK:STARTED"), "DEVICE_SCAN_ACK") == 0);
    assert(strcmp(fleet::replyPrefixOf("SCAN_ACK:STARTED"), "SCAN_ACK") == 0);
    assert(fleet::replyPrefixOf("GPS: LOCKED") == nullptr);
}

static void testLargeFleetAllAnswered() {
    std::vector<std::string> nodes;
    for (int i = 10; i < 10 + 47; ++i) nodes.push_back("AH" + std::to_string(i));
    reset(nodes);
    [[maybe_unused]] const bool started = fleet::onCommand("AH01", "ALL", "DEVICE_SCAN_START:0:300", nullptr, 0, 1000);
    assert(started);
    for (const std::string &n : nodes) fleet::onReply(n.c_str(), "DEVICE_SCAN_ACK:STARTED", false, 2000);
    [[maybe_unused]] const std::string quiet = next(30000);
    assert(quiet.empty());
}

int main() {
    testRunOnce();
    testLargeFleetAllAnswered();
    testRelayAll();
    testRelaySuppressed();
    testRelayTarget();
    testReplyCap();
    testNoStaleReplay();
    testMissedCommand();
    testAnswerWhat();
    testParseFleetCmd();
    testHasOrigin();
    testRxFrame();
    testHopsLimit();
    testSelfTargetAndNonRelayable();
    testSentNotRelayedByOrigin();
    testSendRetry();
    testJson();
    printf("test_fleet: all passed\n");
    return 0;
}
