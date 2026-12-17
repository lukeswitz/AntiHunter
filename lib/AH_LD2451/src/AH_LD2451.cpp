// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "AH_LD2451.h"

#include <string.h>

namespace {
constexpr uint8_t REPORT_HEAD[4] = {0xF4, 0xF3, 0xF2, 0xF1};
constexpr uint8_t REPORT_TAIL[4] = {0xF8, 0xF7, 0xF6, 0xF5};
constexpr uint8_t CMD_HEAD[4] = {0xFD, 0xFC, 0xFB, 0xFA};
constexpr uint8_t CMD_TAIL[4] = {0x04, 0x03, 0x02, 0x01};

constexpr uint16_t CMD_ENABLE_CONFIG = 0x00FF;
constexpr uint16_t CMD_END_CONFIG = 0x00FE;
constexpr uint16_t CMD_SET_DETECTION = 0x0002;
constexpr uint16_t CMD_READ_DETECTION = 0x0012;
constexpr uint16_t CMD_SET_SENSITIVITY = 0x0003;
constexpr uint16_t CMD_READ_SENSITIVITY = 0x0013;
constexpr uint16_t CMD_READ_FIRMWARE = 0x00A0;
constexpr uint16_t CMD_FACTORY_RESET = 0x00A2;
constexpr uint16_t ACK_FLAG = 0x0100;

constexpr uint8_t APPROACH_BYTE = 0x00;
constexpr size_t TARGET_BYTES = 5;

uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
}

LD2451::LD2451(HardwareSerial &uart) : _uart(uart) {}

bool LD2451::begin(uint32_t baud, uint32_t serialConfig, int8_t rxPin, int8_t txPin) {
    if (!_dataMutex) _dataMutex = xSemaphoreCreateMutex();
    if (!_cmdMutex) _cmdMutex = xSemaphoreCreateMutex();
    if (!_targetSem) _targetSem = xSemaphoreCreateBinary();
    if (!_ackSem) _ackSem = xSemaphoreCreateBinary();
    if (!_dataMutex || !_cmdMutex || !_targetSem || !_ackSem) return false;
    _uart.begin(baud, serialConfig, rxPin, txPin);
    resync();
    if (_task) return true;
    return xTaskCreatePinnedToCore(readerTask, "ld2451", 4096, this, 5, &_task, 0) == pdPASS;
}

void LD2451::readerTask(void *self) {
    LD2451 *s = static_cast<LD2451 *>(self);
    uint8_t buf[128];
    for (;;) {
        const int avail = s->_uart.available();
        if (avail <= 0) {
            vTaskDelay(pdMS_TO_TICKS(2));
            continue;
        }
        const size_t n = s->_uart.readBytes(buf, (size_t)avail < sizeof(buf) ? (size_t)avail : sizeof(buf));
        s->_rxBytes.fetch_add((uint32_t)n, std::memory_order_relaxed);
        for (size_t i = 0; i < n; i++) s->feed(buf[i]);
    }
}

void LD2451::resync() {
    _state = State::HEADER;
    _kind = Kind::NONE;
    memset(_hdr, 0, sizeof(_hdr));
    _len = 0;
    _got = 0;
}

bool LD2451::tailMatches(const uint8_t *p) const {
    return memcmp(p, _kind == Kind::REPORT ? REPORT_TAIL : CMD_TAIL, 4) == 0;
}

void LD2451::feed(uint8_t b) {
    switch (_state) {
    case State::HEADER:
        memmove(_hdr, _hdr + 1, 3);
        _hdr[3] = b;
        if (memcmp(_hdr, REPORT_HEAD, 4) == 0) {
            _kind = Kind::REPORT;
            _state = State::LEN_LO;
        } else if (memcmp(_hdr, CMD_HEAD, 4) == 0) {
            _kind = Kind::ACK;
            _state = State::LEN_LO;
        }
        return;
    case State::LEN_LO:
        _len = b;
        _state = State::LEN_HI;
        return;
    case State::LEN_HI:
        _len |= (uint16_t)b << 8;
        if ((_len == 0 && _kind != Kind::REPORT) || _len > MAX_PAYLOAD) {
            _framesBad.fetch_add(1, std::memory_order_relaxed);
            resync();
            return;
        }
        _got = 0;
        _state = State::PAYLOAD;
        return;
    case State::PAYLOAD:
    case State::TAIL:
        _payload[_got++] = b;
        if (_got < (size_t)_len + 4) return;
        if (tailMatches(_payload + _got - 4)) {
            finishFrame(_got - 4);
            resync();
            return;
        }
        if (_kind == Kind::ACK && _got < (size_t)_len + 4 + MAX_TAIL_SLACK) {
            _state = State::TAIL;
            return;
        }
        _framesBad.fetch_add(1, std::memory_order_relaxed);
        resync();
        return;
    }
}

void LD2451::finishFrame(size_t payloadLen) {
    if (_kind == Kind::REPORT) handleReport(_payload, payloadLen);
    else handleAck(_payload, payloadLen);
}

void LD2451::handleReport(const uint8_t *p, size_t n) {
    if (n == 0) {
        _alarm.store(false);
        _framesOk.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (n < 2) {
        _framesBad.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    const uint8_t count = p[0];
    if (n != 2 + (size_t)count * TARGET_BYTES) {
        _framesBad.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    std::vector<LD2451Target> found;
    found.reserve(count);
    for (uint8_t i = 0; i < count; i++) {
        const uint8_t *t = p + 2 + (size_t)i * TARGET_BYTES;
        LD2451Target tg;
        tg.angleDeg = (int8_t)((int)t[0] - 0x80);
        tg.distanceM = t[1];
        tg.approaching = (t[2] == APPROACH_BYTE);
        tg.speedKmh = t[3];
        tg.snr = t[4];
        found.push_back(tg);
    }
    _alarm.store(p[1] == 0x01);
    _framesOk.fetch_add(1, std::memory_order_relaxed);
    if (count == 0) return;
    if (xSemaphoreTake(_dataMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        _targets.swap(found);
        xSemaphoreGive(_dataMutex);
    }
    _targetFrames.fetch_add(1, std::memory_order_relaxed);
    xSemaphoreGive(_targetSem);
}

void LD2451::handleAck(const uint8_t *p, size_t n) {
    if (n < 4) {
        _framesBad.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    _framesOk.fetch_add(1, std::memory_order_relaxed);
    const uint16_t want = _ackWant.load();
    if (want == 0 || le16(p) != (uint16_t)(want | ACK_FLAG)) return;
    _ackStatus = le16(p + 2);
    _ackValueLen = n - 4;
    memcpy(_ackValue, p + 4, _ackValueLen);
    _ackWant.store(0);
    xSemaphoreGive(_ackSem);
}

bool LD2451::sendCommand(uint16_t word, const uint8_t *value, size_t valueLen) {
    uint8_t frame[4 + 2 + 2 + 8 + 4];
    if (valueLen > 8) return false;
    size_t i = 0;
    memcpy(frame + i, CMD_HEAD, 4);
    i += 4;
    const uint16_t len = (uint16_t)(2 + valueLen);
    frame[i++] = (uint8_t)(len & 0xFF);
    frame[i++] = (uint8_t)(len >> 8);
    frame[i++] = (uint8_t)(word & 0xFF);
    frame[i++] = (uint8_t)(word >> 8);
    if (valueLen) memcpy(frame + i, value, valueLen);
    i += valueLen;
    memcpy(frame + i, CMD_TAIL, 4);
    i += 4;
    return _uart.write(frame, i) == i;
}

bool LD2451::command(uint16_t word, const uint8_t *value, size_t valueLen, uint8_t *reply, size_t replyCap,
                     size_t *replyLen) {
    xSemaphoreTake(_ackSem, 0);
    _ackWant.store(word);
    if (!sendCommand(word, value, valueLen)) {
        _ackWant.store(0);
        return false;
    }
    if (xSemaphoreTake(_ackSem, pdMS_TO_TICKS(ACK_TIMEOUT_MS)) != pdTRUE) {
        _ackWant.store(0);
        return false;
    }
    if (_ackStatus != 0) return false;
    if (reply) {
        const size_t n = _ackValueLen < replyCap ? _ackValueLen : replyCap;
        memcpy(reply, _ackValue, n);
        if (replyLen) *replyLen = n;
    }
    return true;
}

bool LD2451::configured(uint16_t word, const uint8_t *value, size_t valueLen, uint8_t *reply, size_t replyCap,
                        size_t *replyLen) {
    if (xSemaphoreTake(_cmdMutex, portMAX_DELAY) != pdTRUE) return false;
    const uint8_t enable[2] = {0x01, 0x00};
    bool ok = command(CMD_ENABLE_CONFIG, enable, sizeof(enable), nullptr, 0, nullptr);
    if (ok) ok = command(word, value, valueLen, reply, replyCap, replyLen);
    const bool ended = command(CMD_END_CONFIG, nullptr, 0, nullptr, 0, nullptr);
    xSemaphoreGive(_cmdMutex);
    return ok && ended;
}

bool LD2451::endConfiguration() {
    if (xSemaphoreTake(_cmdMutex, portMAX_DELAY) != pdTRUE) return false;
    const bool ok = command(CMD_END_CONFIG, nullptr, 0, nullptr, 0, nullptr);
    xSemaphoreGive(_cmdMutex);
    return ok;
}

bool LD2451::setDetection(const LD2451Detection &d) {
    const uint8_t v[4] = {d.maxDistanceM, d.direction, d.minSpeedKmh, d.noTargetDelayS};
    if (!configured(CMD_SET_DETECTION, v, sizeof(v), nullptr, 0, nullptr)) return false;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    _detection = d;
    xSemaphoreGive(_dataMutex);
    return true;
}

bool LD2451::readDetection() {
    uint8_t r[4];
    size_t n = 0;
    if (!configured(CMD_READ_DETECTION, nullptr, 0, r, sizeof(r), &n) || n < 4) return false;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    _detection = {r[0], r[1], r[2], r[3]};
    xSemaphoreGive(_dataMutex);
    return true;
}

bool LD2451::setSensitivity(const LD2451Sensitivity &s) {
    const uint8_t v[4] = {s.triggerCount, s.snrThreshold, 0x00, 0x00};
    if (!configured(CMD_SET_SENSITIVITY, v, sizeof(v), nullptr, 0, nullptr)) return false;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    _sensitivity = s;
    xSemaphoreGive(_dataMutex);
    return true;
}

bool LD2451::readSensitivity() {
    uint8_t r[4];
    size_t n = 0;
    if (!configured(CMD_READ_SENSITIVITY, nullptr, 0, r, sizeof(r), &n) || n < 2) return false;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    _sensitivity = {r[0], r[1]};
    xSemaphoreGive(_dataMutex);
    return true;
}

bool LD2451::readFirmware() {
    uint8_t r[16];
    size_t n = 0;
    if (!configured(CMD_READ_FIRMWARE, nullptr, 0, r, sizeof(r), &n) || n < 8) return false;
    const uint16_t ver = le16(r + 2);
    char text[32];
    snprintf(text, sizeof(text), "V%X.%02X.%08lX", (unsigned)(ver >> 8), (unsigned)(ver & 0xFF),
             (unsigned long)le32(r + 4));
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    _firmware = text;
    xSemaphoreGive(_dataMutex);
    return true;
}

bool LD2451::factoryReset() {
    return configured(CMD_FACTORY_RESET, nullptr, 0, nullptr, 0, nullptr);
}

bool LD2451::waitForTargets(uint32_t timeoutMs) {
    return xSemaphoreTake(_targetSem, pdMS_TO_TICKS(timeoutMs)) == pdTRUE;
}

std::vector<LD2451Target> LD2451::takeTargets() {
    std::vector<LD2451Target> out;
    if (xSemaphoreTake(_dataMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        out.swap(_targets);
        xSemaphoreGive(_dataMutex);
    }
    return out;
}

LD2451Detection LD2451::detection() const {
    LD2451Detection d;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    d = _detection;
    xSemaphoreGive(_dataMutex);
    return d;
}

LD2451Sensitivity LD2451::sensitivity() const {
    LD2451Sensitivity s;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    s = _sensitivity;
    xSemaphoreGive(_dataMutex);
    return s;
}

String LD2451::firmware() const {
    String f;
    xSemaphoreTake(_dataMutex, portMAX_DELAY);
    f = _firmware;
    xSemaphoreGive(_dataMutex);
    return f;
}
