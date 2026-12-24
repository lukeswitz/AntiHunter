// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <cstddef>
#include <cstdint>

#include "cache_heap.h"

// Erases about the oldest eighth of a map by last-seen age, calling onEvict before each erase; no allocation.
template <class Map, class LastSeenOf, class OnEvict>
size_t shedOldestEighth(Map &m, uint32_t now, LastSeenOf lastSeenOf, OnEvict onEvict)
{
    const size_t n = m.size();
    if (n == 0) return 0;
    const size_t target = n / 8 ? n / 8 : 1;
    uint32_t minAge = UINT32_MAX, maxAge = 0;
    for (const auto &kv : m) {
        const uint32_t a = now - lastSeenOf(kv.second);
        if (a < minAge) minAge = a;
        if (a > maxAge) maxAge = a;
    }
    const uint64_t span = (uint64_t)(maxAge - minAge) + 1;
    auto bucketOf = [&](const typename Map::mapped_type &v) -> uint32_t {
        return (uint32_t)((uint64_t)(now - lastSeenOf(v) - minAge) * 64 / span);
    };
    size_t hist[64] = {0};
    for (const auto &kv : m) hist[bucketOf(kv.second)]++;
    uint32_t cut = 64;
    size_t acc = 0;
    while (cut > 0 && acc < target) acc += hist[--cut];
    size_t takeAtCut = target - (acc - hist[cut]);
    size_t dropped = 0;
    for (auto it = m.begin(); it != m.end();) {
        const uint32_t b = bucketOf(it->second);
        bool drop = b > cut;
        if (b == cut && takeAtCut) {
            drop = true;
            takeAtCut--;
        }
        if (!drop) {
            ++it;
            continue;
        }
        onEvict(*it);
        it = m.erase(it);
        dropped++;
    }
    return dropped;
}

// Caller holds the map's lock and is about to insert a new key: frees room in the cache region,
// first from other caches and then the oldest eighth of this map by lastSeenOf.
template <class Map, class LastSeenOf>
void cacheMakeRoomFor(Map &m, uint32_t now, LastSeenOf lastSeenOf)
{
    struct Ctx {
        Map *m = nullptr;
        uint32_t now = 0;
        LastSeenOf lastSeenOf;
    };
    Ctx ctx{&m, now, lastSeenOf};
    cacheHeapMakeRoom(sizeof(typename Map::value_type) + 4 * sizeof(void *), &m,
                      [](void *c) -> size_t {
                          auto *x = static_cast<Ctx *>(c);
                          return shedOldestEighth(*x->m, x->now, x->lastSeenOf,
                                                  [](const typename Map::value_type &) {});
                      },
                      &ctx);
}
