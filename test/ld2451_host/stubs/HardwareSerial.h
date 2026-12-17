// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <vector>

class HardwareSerial {
public:
    std::function<void(const std::vector<uint8_t> &)> onWrite;
    std::vector<std::vector<uint8_t>> written;

    void begin(uint32_t, uint32_t, int8_t, int8_t) {}

    int available() {
        std::lock_guard<std::mutex> lk(_m);
        return (int)_rx.size();
    }

    size_t readBytes(uint8_t *buf, size_t n) {
        std::lock_guard<std::mutex> lk(_m);
        size_t i = 0;
        while (i < n && !_rx.empty()) {
            buf[i++] = _rx.front();
            _rx.pop_front();
        }
        return i;
    }

    size_t write(const uint8_t *buf, size_t n) {
        std::vector<uint8_t> frame(buf, buf + n);
        {
            std::lock_guard<std::mutex> lk(_m);
            written.push_back(frame);
        }
        if (onWrite) onWrite(frame);
        return n;
    }

    void inject(const std::vector<uint8_t> &bytes) {
        std::lock_guard<std::mutex> lk(_m);
        _rx.insert(_rx.end(), bytes.begin(), bytes.end());
    }

private:
    std::mutex _m;
    std::deque<uint8_t> _rx;
};
