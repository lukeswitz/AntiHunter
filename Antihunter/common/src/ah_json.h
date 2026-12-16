// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <ArduinoJson.h>

extern "C" {
#include "esp_heap_caps.h"
}

class AhJsonAllocator : public ArduinoJson::Allocator {
public:
    void* allocate(size_t size) override {
        void* p = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        return p ? p : heap_caps_malloc(size, MALLOC_CAP_DEFAULT);
    }
    void deallocate(void* p) override { heap_caps_free(p); }
    void* reallocate(void* p, size_t size) override {
        void* q = heap_caps_realloc(p, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        return q ? q : heap_caps_realloc(p, size, MALLOC_CAP_DEFAULT);
    }
    static ArduinoJson::Allocator* get() {
        static AhJsonAllocator a;
        return &a;
    }
};

template <typename D>
inline bool ahHas(const D& d, const char* key) {
    return !d[key].isNull();
}
