// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <new>
#include <string>
#include <vector>

class String {
public:
    String() {}
    String(const char *c) : s(c ? c : "") {}
    String(const std::string &c) : s(c) {}
    String(int v) : s(std::to_string(v)) {}
    String(unsigned v) : s(std::to_string(v)) {}
    String(long v) : s(std::to_string(v)) {}
    String(unsigned long v) : s(std::to_string(v)) {}
    String(double v, unsigned d = 2) { char b[64]; snprintf(b, sizeof b, "%.*f", (int)d, v); s = b; }
    String &operator+=(const String &o) { s += o.s; return *this; }
    friend String operator+(const String &a, const String &b) { return String(a.s + b.s); }
    const char *c_str() const { return s.c_str(); }
    bool equalsIgnoreCase(const char *c) const { return strcasecmp(s.c_str(), c) == 0; }
    size_t length() const { return s.size(); }
    std::string s;
};

struct HostSerial {
    std::function<void(const std::string &)> sink;
    void printf(const char *f, ...) {
        char b[2048];
        va_list a;
        va_start(a, f);
        vsnprintf(b, sizeof b, f, a);
        va_end(a);
        if (sink) sink(b);
    }
    void println(const char *c) { if (sink) sink(std::string(c) + "\n"); }
    void println(const String &c) { println(c.c_str()); }
};
extern HostSerial Serial;
uint32_t millis();

typedef int BaseType_t;
typedef unsigned UBaseType_t;
typedef uint32_t TickType_t;
typedef void *TaskHandle_t;
struct HostQueue;
typedef HostQueue *QueueHandle_t;
#define pdTRUE 1
#define pdPASS 1
#define pdFALSE 0
#define pdMS_TO_TICKS(x) (x)
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_8BIT 2
#define MALLOC_CAP_DEFAULT 4
struct TaskEnd {};
void vTaskDelay(TickType_t t);
void vTaskDelete(TaskHandle_t);
QueueHandle_t xQueueCreateWithCaps(unsigned n, size_t sz, int caps);
void vQueueDeleteWithCaps(QueueHandle_t q);
BaseType_t xQueueReset(QueueHandle_t q);
BaseType_t xQueueReceive(QueueHandle_t q, void *out, TickType_t t);
BaseType_t xQueueSend(QueueHandle_t q, const void *in, TickType_t t);
unsigned uxQueueMessagesWaiting(QueueHandle_t q);
void *heap_caps_malloc(size_t n, int caps);
