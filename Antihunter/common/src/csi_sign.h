// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "csi_metric.h"

static const int CSI_SIGN_BASIS = 5;
static const float CSI_SIGN_CONFIDENT = 0.7f;
static const uint16_t CSI_SIGN_MIN_FRAMES = 5;
static const uint16_t CSI_SIGN_AVG_FRAMES = 100;

struct CsiSignBasis {
    float q[CSI_SIGN_BASIS][CSI_NSUB] = {};
    int n = 0;

    explicit CsiSignBasis(int tones) : n(tones) {
        for (int b = 0; b < CSI_SIGN_BASIS; b++) {
            for (int k = 0; k < n; k++) q[b][k] = powf(tone(k) / 28.0f, (float)b);
            for (int pass = 0; pass < 2; pass++) {
                for (int c = 0; c < b; c++) {
                    float dot = 0.0f;
                    for (int k = 0; k < n; k++) dot += q[b][k] * q[c][k];
                    for (int k = 0; k < n; k++) q[b][k] -= dot * q[c][k];
                }
            }
            float len = 0.0f;
            for (int k = 0; k < n; k++) len += q[b][k] * q[b][k];
            len = sqrtf(len);
            for (int k = 0; k < n; k++) q[b][k] /= len;
        }
    }

    static float tone(int k) {
#if CONFIG_SOC_WIFI_HE_SUPPORT
        return (float)(2 * k - 26);
#else
        return (float)(CSI_SUB_IDX[k] >= 32 ? CSI_SUB_IDX[k] - 64 : CSI_SUB_IDX[k]);
#endif
    }

    void ripple(const float *a, float *out) const {
        for (int k = 0; k < n; k++) out[k] = a[k] * a[k];
        for (int b = 0; b < CSI_SIGN_BASIS; b++) {
            float dot = 0.0f;
            for (int k = 0; k < n; k++) dot += out[k] * q[b][k];
            for (int k = 0; k < n; k++) out[k] -= dot * q[b][k];
        }
    }
};

struct CsiSignPair {
    float usual[CSI_NSUB] = {};
    float other[CSI_NSUB] = {};
    uint16_t seen = 0;
};

static inline float csiSignLikeness(const CsiSignBasis &basis, const float *a, const float *b) {
    float ra[CSI_NSUB];
    float rb[CSI_NSUB];
    basis.ripple(a, ra);
    basis.ripple(b, rb);
    float dot = 0.0f;
    float aa = 0.0f;
    float bb = 0.0f;
    for (int k = 0; k < basis.n; k++) {
        dot += ra[k] * rb[k];
        aa += ra[k] * ra[k];
        bb += rb[k] * rb[k];
    }
    return aa * bb > 0.0f ? dot / sqrtf(aa * bb) : 0.0f;
}

static inline bool csiSignOpposite(float likeness) {
    return likeness < 0.0f && likeness * likeness >= CSI_SIGN_CONFIDENT;
}

static inline bool csiSignCorrect(const CsiSignBasis &basis, CsiSignPair &pair, const float *slow, float *a) {
    const bool known = pair.seen > CSI_SIGN_MIN_FRAMES;
    const float like = csiSignLikeness(basis, pair.seen ? pair.usual : slow, a);
    const bool flipped = known && csiSignOpposite(csiSignLikeness(basis, pair.usual, pair.other))
                             ? csiSignLikeness(basis, pair.other, a) > like
                             : csiSignOpposite(like);
    if (!flipped) {
        if (pair.seen) for (int k = 0; k < basis.n; k++) pair.usual[k] += CSI_SLOW_ALPHA * (a[k] - pair.usual[k]);
        return true;
    }
    if (!pair.seen) memcpy(pair.usual, slow, sizeof pair.usual);
    if (pair.seen < 0xFFFF) pair.seen++;
    const float w = pair.seen < CSI_SIGN_AVG_FRAMES ? 1.0f / (float)pair.seen : CSI_SLOW_ALPHA;
    float sum = 0.0f;
    for (int k = 0; k < basis.n; k++) {
        const float raw = a[k];
        if (known) a[k] = fmaxf(raw + pair.usual[k] - pair.other[k], 0.0f);
        pair.other[k] += w * (raw - pair.other[k]);
        sum += a[k];
    }
    if (!known || sum <= 0.0f) return false;
    for (int k = 0; k < basis.n; k++) a[k] *= (float)basis.n / sum;
    return true;
}
