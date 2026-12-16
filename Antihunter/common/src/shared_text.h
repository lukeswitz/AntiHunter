// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <mutex>

template <typename S>
class SharedTextT {
public:
    SharedTextT() = default;
    explicit SharedTextT(const char *s) : v_(s) {}
    SharedTextT(const SharedTextT &) = delete;
    SharedTextT &operator=(const SharedTextT &) = delete;

    S get() const {
        std::lock_guard<std::mutex> lk(m_);
        return v_;
    }
    void set(const S &s) {
        std::lock_guard<std::mutex> lk(m_);
        v_ = s;
    }
    SharedTextT &operator=(const S &s) {
        set(s);
        return *this;
    }
    SharedTextT &operator=(const char *s) {
        set(S(s));
        return *this;
    }
    operator S() const { return get(); }

private:
    mutable std::mutex m_;
    S v_;
};

template <typename S>
inline S operator+(const SharedTextT<S> &a, const char *b) {
    S s = a.get();
    s += b;
    return s;
}

template <typename S>
inline S operator+(const SharedTextT<S> &a, const S &b) {
    S s = a.get();
    s += b;
    return s;
}

#ifdef ARDUINO
#include <WString.h>
using SharedText = SharedTextT<String>;
#endif
