// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <chrono>
#include <cstdio>
#include <thread>
#include <vector>

#include "AH_LD2451.h"

static int g_fail = 0;
static int g_pass = 0;

static void check(bool ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    (ok ? g_pass : g_fail)++;
}

using Bytes = std::vector<uint8_t>;

static Bytes ack(const Bytes &body) {
    Bytes f = {0xFD, 0xFC, 0xFB, 0xFA, (uint8_t)body.size(), 0x00};
    f.insert(f.end(), body.begin(), body.end());
    f.insert(f.end(), {0x04, 0x03, 0x02, 0x01});
    return f;
}

static void settle(LD2451 &s, uint32_t frames) {
    for (int i = 0; i < 200 && s.framesOk() + s.framesBad() < frames; i++)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
}

int main() {
    HardwareSerial &uart = *new HardwareSerial;
    bool replyFirmwareLen0B = true;
    bool failNextSet = false;
    bool silent = false;

    uart.onWrite = [&](const Bytes &f) {
        if (silent || f.size() < 10) return;
        const uint16_t word = (uint16_t)(f[6] | (f[7] << 8));
        switch (word) {
        case 0x00FF: uart.inject(ack({0xFF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00})); break;
        case 0x00FE: uart.inject(ack({0xFE, 0x01, 0x00, 0x00})); break;
        case 0x0002:
            uart.inject(ack({0x02, 0x01, (uint8_t)(failNextSet ? 0x01 : 0x00), 0x00}));
            failNextSet = false;
            break;
        case 0x0012: uart.inject(ack({0x12, 0x01, 0x00, 0x00, 0x64, 0x01, 0x05, 0x02})); break;
        case 0x0003: uart.inject(ack({0x03, 0x01, 0x00, 0x00})); break;
        case 0x0013: uart.inject(ack({0x13, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00})); break;
        case 0x00A0: {
            Bytes body = {0xA0, 0x01, 0x00, 0x00, 0x51, 0x24, 0x01, 0x01, 0x10, 0x15, 0x05, 0x24};
            Bytes f2 = ack(body);
            if (replyFirmwareLen0B) f2[4] = 0x0B;
            uart.inject(f2);
            break;
        }
        case 0x00A2: uart.inject(ack({0xA2, 0x01, 0x00, 0x00})); break;
        default: break;
        }
    };

    LD2451 s(uart);
    check(s.begin(115200, SERIAL_8N1, 1, 2), "begin starts the reader task");

    const Bytes vendorReport = {0xF4, 0xF3, 0xF2, 0xF1, 0x11, 0x00, 0x03, 0x01, 0x8A, 0x28, 0x00, 0x3C, 0x15, 0x8A,
                                0x1E, 0x01, 0x3C, 0x0F, 0x76, 0x5F, 0x00, 0x3C, 0x0F, 0xF8, 0xF7, 0xF6, 0xF5};
    uart.inject(vendorReport);
    check(s.waitForTargets(1000), "vendor report example signals targets");
    auto t = s.takeTargets();
    check(t.size() == 3, "vendor report example has 3 targets");
    if (t.size() == 3) {
        check(t[0].angleDeg == 10 && t[0].distanceM == 40 && t[0].speedKmh == 60 && t[0].snr == 0x15,
              "target 1: 10 deg, 40 m, 60 km/h, SNR 0x15");
        check(t[1].angleDeg == 10 && t[1].distanceM == 30 && t[1].speedKmh == 60 && t[1].snr == 0x0F,
              "target 2: 10 deg, 30 m, 60 km/h, SNR 0x0F");
        check(t[2].angleDeg == -10 && t[2].distanceM == 95 && t[2].speedKmh == 60 && t[2].snr == 0x0F,
              "target 3: -10 deg, 95 m, 60 km/h, SNR 0x0F");
        check(t[0].approaching && !t[1].approaching && t[2].approaching,
              "direction per the vendor worked example: byte 00 approaching, 01 away");
    }
    check(s.alarm(), "alarm byte 01 sets the alarm");
    check(s.takeTargets().empty(), "takeTargets clears the buffer");

    const uint32_t bad0 = s.framesBad(), ok0 = s.framesOk();
    uart.inject({0xF4, 0xF3, 0xF2, 0xF1, 0x00, 0x00, 0xF8, 0xF7, 0xF6, 0xF5});
    settle(s, ok0 + bad0 + 1);
    check(s.framesOk() == ok0 + 1 && s.framesBad() == bad0, "zero-target frame counts as a good frame");
    check(!s.alarm(), "zero-target frame clears the alarm");
    check(!s.waitForTargets(50), "zero-target frame does not signal targets");

    const uint32_t bad1 = s.framesBad();
    Bytes junk = {0x00, 0xF4, 0x13, 0x37, 0xF4, 0xF3, 0xF2, 0xF1, 0x07, 0x00, 0x01, 0x00, 0x80, 0x05, 0x00, 0x05,
                  0x09, 0xAA, 0xBB, 0xCC, 0xDD};
    junk.insert(junk.end(), vendorReport.begin(), vendorReport.end());
    uart.inject(junk);
    check(s.waitForTargets(1000), "valid frame after garbage and a bad tail is still parsed");
    check(s.takeTargets().size() == 3, "resync recovers the full 3-target frame");
    check(s.framesBad() == bad1 + 1, "the bad-tail frame is counted once");

    const uint32_t bad2 = s.framesBad();
    uart.inject({0xF4, 0xF3, 0xF2, 0xF1, 0x07, 0x00, 0x02, 0x00, 0x80, 0x05, 0x00, 0x05, 0x09, 0xF8, 0xF7, 0xF6, 0xF5});
    settle(s, s.framesOk() + bad2 + 1);
    check(s.framesBad() == bad2 + 1, "count 2 with a 1-target length is rejected");
    check(!s.waitForTargets(50), "rejected frame does not signal targets");

    uart.written.clear();
    check(s.setDetection({0x64, 0x01, 0x05, 0x02}), "setDetection succeeds on success ACKs");
    const Bytes wantEnable = {0xFD, 0xFC, 0xFB, 0xFA, 0x04, 0x00, 0xFF, 0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01};
    const Bytes wantSet = {0xFD, 0xFC, 0xFB, 0xFA, 0x06, 0x00, 0x02, 0x00, 0x64, 0x01,
                           0x05, 0x02, 0x04, 0x03, 0x02, 0x01};
    const Bytes wantEnd = {0xFD, 0xFC, 0xFB, 0xFA, 0x02, 0x00, 0xFE, 0x00, 0x04, 0x03, 0x02, 0x01};
    check(uart.written.size() == 3 && uart.written[0] == wantEnable && uart.written[1] == wantSet &&
              uart.written[2] == wantEnd,
          "setDetection writes the vendor's enable, set (64 01 05 02) and end frames byte for byte");

    check(s.readDetection(), "readDetection succeeds");
    const LD2451Detection d = s.detection();
    check(d.maxDistanceM == 100 && d.direction == 1 && d.minSpeedKmh == 5 && d.noTargetDelayS == 2,
          "readDetection stores 100 m, approach only, 5 km/h, 2 s");

    check(s.setSensitivity({2, 8}), "setSensitivity succeeds");
    check(uart.written.size() >= 2 &&
              uart.written[uart.written.size() - 2] ==
                  Bytes({0xFD, 0xFC, 0xFB, 0xFA, 0x06, 0x00, 0x03, 0x00, 0x02, 0x08, 0x00, 0x00, 0x04, 0x03, 0x02,
                         0x01}),
          "setSensitivity writes the vendor's 02 08 00 00 frame");
    check(s.readSensitivity(), "readSensitivity succeeds");
    check(s.sensitivity().triggerCount == 1 && s.sensitivity().snrThreshold == 0,
          "readSensitivity stores trigger 1, SNR 0 (program default)");

    check(s.readFirmware(), "readFirmware accepts the vendor reply with its misprinted length 0B");
    check(s.firmware() == "V1.01.24051510", "firmware text is V1.01.24051510");
    replyFirmwareLen0B = false;
    check(s.readFirmware() && s.firmware() == "V1.01.24051510", "readFirmware also accepts the correct length 0C");

    check(s.factoryReset(), "factoryReset succeeds");
    check(s.endConfiguration(), "endConfiguration alone succeeds");

    failNextSet = true;
    check(!s.setDetection({0x50, 0x02, 0x01, 0x01}), "status 01 in the ACK makes the command fail");
    check(s.detection().maxDistanceM == 100, "a failed set keeps the stored parameters");

    silent = true;
    const auto t0 = std::chrono::steady_clock::now();
    const bool noAck = s.readDetection();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    check(!noAck && ms < 2000, "no ACK fails within the timeout instead of hanging");
    silent = false;

    uart.onWrite = [&](const Bytes &f) {
        if (f.size() < 10) return;
        const uint16_t word = (uint16_t)(f[6] | (f[7] << 8));
        uart.inject(vendorReport);
        if (word == 0x00FF) uart.inject(ack({0xFF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}));
        if (word == 0x00FE) uart.inject(ack({0xFE, 0x01, 0x00, 0x00}));
        if (word == 0x0012) uart.inject(ack({0x12, 0x01, 0x00, 0x00, 0x50, 0x02, 0x03, 0x04}));
    };
    s.takeTargets();
    check(s.readDetection(), "a report frame arriving before each ACK does not break the command");
    check(s.detection().maxDistanceM == 0x50, "the interleaved read still stores the ACK value");
    check(s.waitForTargets(500) && s.takeTargets().size() == 3, "the interleaved report frames still deliver targets");

    printf("SUMMARY %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
