// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "csi_metric.h"

static const uint32_t CSI_LINK_STALE_MS = 20000;
static const uint32_t CSI_MOTION_MIN_MS = 300;
static const uint32_t CSI_ELEV_CAP_MS = 6000;
static const uint32_t CSI_ELEV_DECAY = 2;
static const uint32_t CSI_HOLD_MS_DEFAULT = 5000;
static const uint32_t CSI_CONSEC_NEEDED_DEFAULT = 3;
static const uint32_t CSI_Z_GATE_MILLI_DEFAULT = 500;

static inline bool csiLinkUsableFor(bool used, uint32_t packets, uint32_t ageMs, int8_t rssi, bool excluded) {
    if (!used || packets < CSI_LINK_MIN_PKTS) return false;
    if (ageMs >= CSI_LINK_STALE_MS) return false;
    if (excluded) return false;
    return rssi >= CSI_LINK_MIN_RSSI;
}

static inline float csiGateEtaFor(uint32_t thrMilli, float defaultEta) {
    return thrMilli ? ((float)thrMilli / 1000.0f) : defaultEta;
}

static inline bool csiLinkReady(const CsiScorer &sc, uint32_t zMilli) {
    return sc.settled() && (zMilli == 0 || sc.shlen >= CSI_ACF_MIN_HIST);
}

static inline bool csiZPassesFor(float sigZ, uint32_t zMilli) {
    return zMilli == 0 || sigZ * 1000.0f >= (float)zMilli;
}

static inline float csiRelScale(float eta) {
    return eta > CSI_PRESET_ETA_LOW ? eta / CSI_PRESET_ETA_LOW : 1.0f;
}

static inline bool csiRelAbove(const CsiScorer &sc, float eta) {
    const float scale = csiRelScale(eta);
    return sc.shlen >= CSI_ACF_MIN_HIST && sc.sigVar >= CSI_REL_MIN_SIG * scale &&
           sc.sigVar >= CSI_REL_FLOOR_K * scale * sc.sigFloor;
}

static inline bool csiSigAbove(const CsiScorer &sc, float eta, uint32_t zMilli) {
    return sc.psiValid && (sc.sigVar >= eta || csiRelAbove(sc, eta)) && csiZPassesFor(sc.sigZ, zMilli);
}

static inline bool csiMotionLasting(const CsiScorer &sc, const CsiWindowChange &w, float eta) {
    if (!w.lasting) return false;
    if (w.var >= eta) return true;
    const float scale = csiRelScale(eta);
    return sc.shlen >= CSI_ACF_MIN_HIST && w.var >= CSI_LASTING_MIN_SIG * scale &&
           w.var >= CSI_LASTING_FLOOR_K * scale * sc.sigFloor;
}

static inline bool csiMotionStrong(const CsiScorer &sc, const CsiWindowChange &w, float eta) {
    if (!w.manySteps) return false;
    if (w.var >= CSI_STRONG_K * eta) return true;
    const float scale = csiRelScale(eta);
    return sc.shlen >= CSI_ACF_MIN_HIST && sc.sigFloor > 0.0f && w.var >= CSI_REL_MIN_SIG * scale &&
           w.var >= CSI_STRONG_K * CSI_REL_FLOOR_K * scale * sc.sigFloor;
}

static inline void csiElevStep(uint8_t &consec, uint32_t &elevMs, uint32_t &lastAboveMs,
                               bool sigAbove, uint32_t nowMs, uint32_t dtMs) {
    if (sigAbove) {
        lastAboveMs = nowMs;
        if (consec < 255) consec++;
        elevMs += dtMs;
        if (elevMs > CSI_ELEV_CAP_MS) elevMs = CSI_ELEV_CAP_MS;
    } else {
        consec = 0;
        const uint32_t decay = dtMs * CSI_ELEV_DECAY;
        elevMs = (elevMs > decay) ? (elevMs - decay) : 0;
    }
}

static inline bool csiMotionStart(bool motion, uint32_t elevMs, uint8_t consec, uint32_t consecNeeded) {
    return !motion && elevMs >= CSI_MOTION_MIN_MS && consec >= consecNeeded;
}

static inline bool csiMotionRelease(bool motion, bool sigAbove, uint32_t nowMs, uint32_t lastAboveMs, uint32_t holdMs) {
    return motion && !sigAbove && (nowMs - lastAboveMs) >= holdMs;
}
