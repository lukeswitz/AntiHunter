// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

template <typename T, size_t N>
class FixedSet {
    static_assert(N > 0 && N <= UINT16_MAX, "FixedSet size out of range");

public:
    static constexpr size_t kCapacity = N;

    bool insert(T v) {
        T *last = v_ + n_;
        T *at = std::lower_bound(v_, last, v);
        if (n_ == N || (at != last && *at == v)) return false;
        std::copy_backward(at, last, last + 1);
        *at = v;
        n_++;
        return true;
    }

    bool contains(T v) const { return std::binary_search(v_, v_ + n_, v); }
    void clear() { n_ = 0; }
    size_t size() const { return n_; }
    const T *begin() const { return v_; }
    const T *end() const { return v_ + n_; }

private:
    T v_[N]{};
    uint16_t n_ = 0;
};

template <uint32_t Max, uint32_t WindowMs>
class BurstWindow {
    static_assert(Max > 0 && WindowMs > 0, "BurstWindow needs a limit and a length");

public:
    bool room(uint32_t now) const { return used_ < Max || now - start_ >= WindowMs; }
    void take(uint32_t now) {
        if (used_ == 0 || now - start_ >= WindowMs) {
            start_ = now;
            used_ = 0;
        }
        used_++;
    }

private:
    uint32_t start_ = 0;
    uint32_t used_ = 0;
};

template <typename Above>
std::vector<uint32_t> topRanked(size_t count, size_t want, Above above) {
    std::vector<uint32_t> top;
    want = std::min(count, want);
    if (!want) return top;
    top.reserve(want);
    for (uint32_t i = 0; i < count; i++) {
        if (top.size() == want) {
            if (!above(i, top.back())) continue;
            top.pop_back();
        }
        top.insert(std::upper_bound(top.begin(), top.end(), i, above), i);
    }
    return top;
}

inline void copyPrintable(char *dst, const void *src, size_t n) {
    const uint8_t *s = static_cast<const uint8_t *>(src);
    for (size_t i = 0; i < n && s[i]; i++)
        if (s[i] >= 0x20 && s[i] != 0x7F) *dst++ = (char)s[i];
    *dst = '\0';
}

inline uint64_t textKey(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (; s && *s; ++s) {
        h ^= (uint8_t)*s;
        h *= 0x100000001b3ULL;
    }
    return h;
}
