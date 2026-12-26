// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <algorithm>

namespace idreport {

constexpr uint32_t RESEND_MS = 60000;
constexpr size_t TAG_SIZE = 10;

struct Report {
    uint8_t anchor[6]{};
    uint16_t macs{};
    uint32_t ms{};

    bool sent() const { return macs != 0; }

    bool due(const uint8_t *nowAnchor, size_t nowMacs, uint32_t now, bool last) const {
        if (!nowMacs) return false;
        if (!sent()) return true;
        if (nowMacs == macs && memcmp(nowAnchor, anchor, sizeof(anchor)) == 0) return false;
        return last || now - ms >= RESEND_MS;
    }

    void note(const uint8_t *nowAnchor, size_t nowMacs, uint32_t now) {
        memcpy(anchor, nowAnchor, sizeof(anchor));
        macs = (uint16_t)nowMacs;
        ms = now;
    }
};

struct Merge {
    char from[TAG_SIZE]{};
    char into[TAG_SIZE]{};
};

inline void copyTag(char (&to)[TAG_SIZE], const char *tag) {
    const size_t n = strnlen(tag, TAG_SIZE - 1);
    memcpy(to, tag, n);
    to[n] = '\0';
}

template <typename List>
void noteMerge(List &pending, const char *from, bool fromSent, const char *into) {
    for (Merge &m : pending) {
        if (strcmp(m.into, from) == 0) copyTag(m.into, into);
    }
    if (!fromSent) return;
    Merge m;
    copyTag(m.from, from);
    copyTag(m.into, into);
    pending.push_back(m);
}

template <typename List, typename Send>
size_t sendMerges(List &pending, Send send) {
    const size_t before = pending.size();
    pending.erase(std::remove_if(pending.begin(), pending.end(), send), pending.end());
    return before - pending.size();
}

}
