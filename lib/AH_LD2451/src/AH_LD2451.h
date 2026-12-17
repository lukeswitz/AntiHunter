// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <Arduino.h>
#include <HardwareSerial.h>
#include <atomic>
#include <vector>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

struct LD2451Target {
    int8_t angleDeg;
    uint8_t distanceM;
    bool approaching;
    uint8_t speedKmh;
    uint8_t snr;
};

struct LD2451Detection {
    uint8_t maxDistanceM;
    uint8_t direction;
    uint8_t minSpeedKmh;
    uint8_t noTargetDelayS;
};

struct LD2451Sensitivity {
    uint8_t triggerCount;
    uint8_t snrThreshold;
};

class LD2451 {
public:
    static constexpr uint8_t DIR_AWAY = 0;
    static constexpr uint8_t DIR_APPROACH = 1;
    static constexpr uint8_t DIR_BOTH = 2;

    explicit LD2451(HardwareSerial &uart);

    bool begin(uint32_t baud, uint32_t serialConfig, int8_t rxPin, int8_t txPin);

    bool waitForTargets(uint32_t timeoutMs);
    std::vector<LD2451Target> takeTargets();
    bool alarm() const { return _alarm.load(); }

    bool setDetection(const LD2451Detection &d);
    bool readDetection();
    bool setSensitivity(const LD2451Sensitivity &s);
    bool readSensitivity();
    bool readFirmware();
    bool factoryReset();
    bool endConfiguration();

    LD2451Detection detection() const;
    LD2451Sensitivity sensitivity() const;
    String firmware() const;

    uint32_t rxBytes() const { return _rxBytes.load(); }
    uint32_t framesOk() const { return _framesOk.load(); }
    uint32_t framesBad() const { return _framesBad.load(); }
    uint32_t targetFrames() const { return _targetFrames.load(); }

private:
    static constexpr size_t MAX_PAYLOAD = 255;
    static constexpr size_t MAX_TAIL_SLACK = 4;
    static constexpr uint32_t ACK_TIMEOUT_MS = 500;

    enum class Kind : uint8_t { NONE, REPORT, ACK };
    enum class State : uint8_t { HEADER, LEN_LO, LEN_HI, PAYLOAD, TAIL };

    HardwareSerial &_uart;
    TaskHandle_t _task = nullptr;
    SemaphoreHandle_t _dataMutex = nullptr;
    SemaphoreHandle_t _targetSem = nullptr;
    SemaphoreHandle_t _ackSem = nullptr;
    SemaphoreHandle_t _cmdMutex = nullptr;

    State _state = State::HEADER;
    Kind _kind = Kind::NONE;
    uint8_t _hdr[4] = {0};
    uint16_t _len = 0;
    uint8_t _payload[MAX_PAYLOAD + MAX_TAIL_SLACK] = {0};
    size_t _got = 0;

    std::vector<LD2451Target> _targets;
    LD2451Detection _detection = {0, 0, 0, 0};
    LD2451Sensitivity _sensitivity = {0, 0};
    String _firmware;

    std::atomic<uint16_t> _ackWant{0};
    uint16_t _ackStatus = 0xFFFF;
    uint8_t _ackValue[MAX_PAYLOAD] = {0};
    size_t _ackValueLen = 0;

    std::atomic<bool> _alarm{false};
    std::atomic<uint32_t> _rxBytes{0};
    std::atomic<uint32_t> _framesOk{0};
    std::atomic<uint32_t> _framesBad{0};
    std::atomic<uint32_t> _targetFrames{0};

    static void readerTask(void *self);
    void feed(uint8_t b);
    void resync();
    bool tailMatches(const uint8_t *p) const;
    void finishFrame(size_t payloadLen);
    void handleReport(const uint8_t *p, size_t n);
    void handleAck(const uint8_t *p, size_t n);

    bool sendCommand(uint16_t word, const uint8_t *value, size_t valueLen);
    bool command(uint16_t word, const uint8_t *value, size_t valueLen, uint8_t *reply, size_t replyCap, size_t *replyLen);
    bool configured(uint16_t word, const uint8_t *value, size_t valueLen, uint8_t *reply, size_t replyCap,
                    size_t *replyLen);
};
