// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <stdint.h>
#include <math.h>
#include <string.h>

#if defined(__has_include)
#if __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif
#endif

#if CONFIG_SOC_WIFI_HE_SUPPORT
#define CSI_BUF_BYTES 114
#define CSI_LEN_LLTF 106
#define CSI_LEN_HTLTF 114
#define CSI_FORCE_LLTF 1
#define CSI_NSUB 57
#else
#define CSI_BUF_BYTES 128
#define CSI_NSUB 47

static const uint8_t CSI_SUB_IDX[CSI_NSUB] = {
    2,  3,  4,  5,  6,  8,  9,  10, 11, 12, 13, 14, 15, 16, 17,
    18, 19, 20, 22, 23, 24, 25, 26,
    38, 39, 40, 41, 42, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
    54, 55, 56, 58, 59, 60, 61, 62, 63
};
#endif
#define CSI_WINDOW_PSI 1

static const float CSI_FAST_ALPHA = 0.25f;
static const float CSI_SLOW_ALPHA = 0.01f;
static const float CSI_WARM_ALPHA = 0.2f;
static const uint8_t CSI_FLOOR_HIST = 120;
static const uint16_t CSI_FLOOR_SAMPLE_EVERY = 32;
static const float CSI_FLOOR_QUANT = 100000.0f;
static const float CSI_VAR_ALPHA = 0.005f;
static const float CSI_VAR_W_FLOOR = 0.01f;
static const float CSI_ACF_ALPHA = 0.0167f;
static const uint16_t CSI_ACF_T = 60;
static const float CSI_ACF_ETA = 0.10f;
static const float CSI_SIG_ETA_C5 = 0.070f;
static const float CSI_SIG_ETA_S3 = 0.140f;
#if CONFIG_SOC_WIFI_HE_SUPPORT
static const float CSI_SIG_ETA = CSI_SIG_ETA_C5;
static const float CSI_PRESET_ETA_LOW = 0.070f;
static const float CSI_PRESET_ETA_MEDIUM = 0.070f;
static const float CSI_PRESET_ETA_HIGH = 0.056f;
#else
static const float CSI_SIG_ETA = CSI_SIG_ETA_S3;
static const float CSI_PRESET_ETA_LOW = 0.140f;
static const float CSI_PRESET_ETA_MEDIUM = 0.140f;
static const float CSI_PRESET_ETA_HIGH = 0.115f;
#endif
static const float CSI_REL_FLOOR_K = 4.0f;
static const float CSI_REL_MIN_SIG = 0.03f;
#if CONFIG_SOC_WIFI_HE_SUPPORT
static const float CSI_PSI_Z = 1.5f;
#else
static const float CSI_PSI_Z = 2.0f;
#endif

static const int CSI_AREA_LINK_NUM = 1;
static const int CSI_AREA_LINK_DEN = 2;
static const int CSI_AREA_LINK_CAP = 2;
static const int CSI_LASTING_BLOCKS = 3;
static const float CSI_LASTING_SHARE = 1.0f / 3.0f;
static const float CSI_LASTING_FLOOR_K = 32.0f;
static const float CSI_STRONG_SHARE = 0.3f;
#if CONFIG_SOC_WIFI_HE_SUPPORT
static const float CSI_LASTING_MIN_SIG = 0.05f;
static const float CSI_STRONG_K = 8.0f;
#else
static const float CSI_LASTING_MIN_SIG = 0.03f;
static const float CSI_STRONG_K = 4.0f;
#endif
static const float CSI_ACF_ETA_SUB = 0.10f;
static const uint8_t CSI_ACF_HIST = 120;
static const uint16_t CSI_ACF_SAMPLE_EVERY = 32;
static const float CSI_ACF_QUANT = 10000.0f;
static const float CSI_ACF_MIN_SPREAD = 0.02f;
static const float CSI_SIG_MIN_SPREAD = 0.01f;
static const float CSI_SIG_QUANT = 20000.0f;
static const uint32_t CSI_PSI_HOLD_MAX_US = 60000000;
static const uint8_t CSI_ACF_MIN_HIST = 12;
static const float CSI_VOTE_FRAC = 0.50f;
static const float CSI_FLOOR_MIN = 0.0004f;
static const uint16_t CSI_WARMUP_PKTS = 40;
static const uint16_t CSI_FLOOR_SETTLE_PKTS = 2 * CSI_ACF_T;
static const uint16_t CSI_ACF_SETTLE_PAIRS = 450;
static const float CSI_SPREAD_ALPHA = 0.02f;
static const float CSI_LINK_MIN_SPREAD = 0.03f;
static const uint32_t CSI_LINK_MIN_PKTS = 60;
static const float CSI_LINK_ARM_SEC = 60.0f;
static const float CSI_LINK_MIN_PAIR_RATE = (float)CSI_ACF_T / CSI_LINK_ARM_SEC;
static const int8_t CSI_LINK_MIN_RSSI = -92;
#if AH_WEB_UI
static const float CSI_HOME_MIN_FPS = 12.0f;

static inline bool csiHomeChannelOk(uint32_t hits, uint32_t trialMs) {
    return trialMs > 0 && (float)hits * 1000.0f / (float)trialMs >= CSI_HOME_MIN_FPS;
}
#endif

#if CONFIG_SOC_WIFI_HE_SUPPORT
static inline int csiWord12(const uint8_t *u) {
    int v = (int)u[0] | ((int)u[1] << 8);
    return (v >= 2048) ? (v - 4096) : v;
}

static inline bool csiAmplitudesLen(const int8_t *buf, uint16_t len, bool firstWordInvalid, float *out) {
    const bool wide = (CSI_FORCE_LLTF != 0) && (len == CSI_LEN_LLTF);
    const int n = wide ? (int)((len - 2) / 4) : (int)(len / 2);
    if (n < 8 || n > CSI_NSUB) return false;
    const int k0 = firstWordInvalid ? (wide ? 1 : 2) : 0;
    if (n - k0 < 8) return false;
    float sum = 0.0f;
    int m = 0;
    const uint8_t *u = reinterpret_cast<const uint8_t *>(buf);
    for (int k = k0; k < n; k++) {
        if (!wide && k == n / 2) continue;
        const float im = wide ? (float)csiWord12(u + k * 4) : (float)buf[k * 2];
        const float re = wide ? (float)csiWord12(u + k * 4 + 2) : (float)buf[k * 2 + 1];
        const float mag = sqrtf(im * im + re * re);
        out[m++] = mag;
        sum += mag;
    }
    if (m < 8) return false;
    if (sum <= 0.0f) return false;
    const float norm = (float)m / sum;
    for (int k = 0; k < m; k++) out[k] *= norm;
    for (int k = m; k < CSI_NSUB; k++) out[k] = 0.0f;
    return true;
}
#else
static inline bool csiAmplitudes(const int8_t *buf, float *out) {
    float sum = 0.0f;
    for (int k = 0; k < CSI_NSUB; k++) {
        const int idx = CSI_SUB_IDX[k];
        const float im = (float)buf[idx * 2];
        const float re = (float)buf[idx * 2 + 1];
        const float mag = sqrtf(im * im + re * re);
        out[k] = mag;
        sum += mag;
    }
    if (sum <= 0.0f) return false;
    const float norm = (float)CSI_NSUB / sum;
    for (int k = 0; k < CSI_NSUB; k++) out[k] *= norm;
    return true;
}
#endif

struct CsiWindowChange {
    float var = 0.0f;
    bool lasting = false;
    bool manySteps = false;
};

struct CsiScorer {
    float fast[CSI_NSUB] = {};
    float slow[CSI_NSUB] = {};
    float var[CSI_NSUB] = {};
    float prevG[CSI_NSUB] = {};
    float mG[CSI_NSUB] = {};
    float mGG[CSI_NSUB] = {};
    float mG2[CSI_NSUB] = {};
    float mD2[CSI_NSUB] = {};
    float acf = 0.0f;
    float acfW = 0.0f;
    float sigVar = 0.0f;
    float vote = 0.0f;
    float psi = 0.0f;
    float acfFloor = 0.0f;
    float acfSpread = 0.0f;
    float acfZ = 0.0f;
    float psiFloor = 0.0f;
    float psiSpread = 0.0f;
    float psiZ = 0.0f;
    float sigFloor = 0.0f;
    float sigSpread = 0.0f;
    float sigZ = 0.0f;
    uint16_t shist[CSI_ACF_HIST] = {};
    uint8_t shlen = 0;
    uint8_t shpos = 0;
    uint16_t ssampCount = 0;
    bool psiValid = false;
    uint16_t ahist[CSI_ACF_HIST] = {};
    uint8_t ahlen = 0;
    uint8_t ahpos = 0;
    uint16_t asampCount = 0;
    uint16_t phist[CSI_ACF_HIST] = {};
    uint8_t phlen = 0;
    uint8_t phpos = 0;
    uint16_t psampCount = 0;
    uint32_t psiHoldUs = 0;
    float floorCache = 0.0f;
    float floorMad = 0.0f;
    float mad = 0.0f;
    float score = 0.0f;
    uint16_t warm = 0;
    uint16_t scored = 0;
    float scoreMean = 0.0f;
    float scoreVar = 0.0f;
    uint16_t hist[CSI_FLOOR_HIST] = {};
    uint8_t hlen = 0;
    uint8_t hpos = 0;
    uint16_t sampCount = 0;
    uint32_t acfPairs = 0;
    uint32_t lagBkt[5] = {};
    uint8_t prevValid = 0;
    float *gring = nullptr;
    float *gS1 = nullptr;
    float *gS2 = nullptr;
    float *gP = nullptr;
    uint8_t gpos = 0;
    uint8_t gcnt = 0;

    bool settled() const { return scored >= CSI_FLOOR_SETTLE_PKTS; }
    bool psiHistReady() const { return phlen >= CSI_ACF_MIN_HIST; }
    float spread() const { return scoreVar > 0.0f ? sqrtf(scoreVar) : 0.0f; }

    void reset() {
        for (int k = 0; k < CSI_NSUB; k++) {
            fast[k] = 0.0f; slow[k] = 0.0f; var[k] = 0.0f;
            prevG[k] = 0.0f; mG[k] = 0.0f; mGG[k] = 0.0f; mG2[k] = 0.0f; mD2[k] = 0.0f;
        }
        acf = 0.0f;
        acfW = 0.0f;
        sigVar = 0.0f;
        vote = 0.0f;
        psi = 0.0f;
        acfFloor = 0.0f;
        acfSpread = CSI_ACF_MIN_SPREAD;
        acfZ = 0.0f;
        psiFloor = 0.0f;
        psiSpread = CSI_ACF_MIN_SPREAD;
        psiZ = 0.0f;
        sigFloor = 0.0f;
        sigSpread = CSI_SIG_MIN_SPREAD;
        sigZ = 0.0f;
        shlen = 0;
        shpos = 0;
        ssampCount = 0;
        psiValid = false;
        phlen = 0;
        phpos = 0;
        psampCount = 0;
        psiHoldUs = 0;
        ahlen = 0;
        ahpos = 0;
        asampCount = 0;
        floorCache = 0.0f;
        floorMad = 0.0f;
        mad = 0.0f;
        score = 0.0f;
        warm = 0;
        scored = 0;
        scoreMean = 0.0f;
        scoreVar = 0.0f;
        hlen = 0;
        hpos = 0;
        sampCount = 0;
        acfPairs = 0;
        for (int i = 0; i < 5; i++) lagBkt[i] = 0;
        prevValid = 0;
        gpos = 0;
        gcnt = 0;
        if (gS1 && gS2 && gP) {
            for (int k = 0; k < CSI_NSUB; k++) { gS1[k] = 0.0f; gS2[k] = 0.0f; gP[k] = 0.0f; }
        }
    }

    void attachWindow(float *block) {
        gring = block;
        gS1 = block ? block + (size_t)CSI_ACF_T * CSI_NSUB : nullptr;
        gS2 = gS1 ? gS1 + CSI_NSUB : nullptr;
        gP = gS2 ? gS2 + CSI_NSUB : nullptr;
    }

    static constexpr size_t windowFloats() { return (size_t)CSI_ACF_T * CSI_NSUB + 3u * CSI_NSUB; }

    float windowPsi(const float *a) {
        if (!gring || !gS1) return -2.0f;
        const uint8_t T = (uint8_t)CSI_ACF_T;
        const bool full = (gcnt >= T);
        const uint8_t lastIdx = (uint8_t)((gpos + T - 1) % T);
        const uint8_t secondIdx = (uint8_t)((gpos + 1) % T);
        for (int k = 0; k < CSI_NSUB; k++) {
            const float G = a[k] * a[k];
            if (full) {
                const float old = gring[gpos * CSI_NSUB + k];
                gS1[k] -= old;
                gS2[k] -= old * old;
                gP[k] -= old * gring[secondIdx * CSI_NSUB + k];
            }
            if (gcnt > 0) gP[k] += gring[lastIdx * CSI_NSUB + k] * G;
            gS1[k] += G;
            gS2[k] += G * G;
            gring[gpos * CSI_NSUB + k] = G;
        }
        gpos = (uint8_t)((gpos + 1) % T);
        if (gcnt < T) gcnt++;
        if (gcnt < T) return -2.0f;
        const uint8_t firstIdx = gpos;
        const uint8_t newIdx = (uint8_t)((gpos + T - 1) % T);
        const float n = (float)gcnt;
        float sum = 0.0f;
        int nb = 0;
        for (int k = 0; k < CSI_NSUB; k++) {
            const float m = gS1[k] / n;
            const float v0 = gS2[k] / n - m * m;
            if (v0 <= 1e-9f) continue;
            const float sa = gS1[k] - gring[firstIdx * CSI_NSUB + k];
            const float sb = gS1[k] - gring[newIdx * CSI_NSUB + k];
            float p = (gP[k] - m * (sa + sb) + (n - 1.0f) * m * m) / (n * v0);
            if (p > 1.0f) p = 1.0f;
            if (p < -1.0f) p = -1.0f;
            sum += p;
            nb++;
        }
        return (nb > 0) ? (sum / (float)nb) : -2.0f;
    }

    CsiWindowChange windowChange() const {
        CsiWindowChange out;
        if (!gring || gcnt < CSI_ACF_T) return out;
        const int len = CSI_ACF_T / CSI_LASTING_BLOCKS;
        const int steps = CSI_ACF_T - 1;
        float whole = 0.0f;
        float part[CSI_LASTING_BLOCKS] = {};
        float size[CSI_ACF_T] = {};
        int tones = 0;
        for (int k = 0; k < CSI_NSUB; k++) {
            float sum = 0.0f;
            float sq = 0.0f;
            float step = 0.0f;
            float prev = 0.0f;
            float partVar[CSI_LASTING_BLOCKS] = {};
            for (int b = 0; b < CSI_LASTING_BLOCKS; b++) {
                float bSum = 0.0f;
                float bSq = 0.0f;
                float bStep = 0.0f;
                for (int i = 0; i < len; i++) {
                    const float g = gring[((gpos + b * len + i) % CSI_ACF_T) * CSI_NSUB + k];
                    const float d = g - prev;
                    bSum += g;
                    bSq += g * g;
                    if (i > 0) bStep += d * d;
                    if (b > 0 || i > 0) {
                        step += d * d;
                        size[b * len + i - 1] += d * d;
                    }
                    prev = g;
                }
                sum += bSum;
                sq += bSq;
                partVar[b] = (bSq - bSum * bSum / (float)len - 0.5f * bStep) / (float)(len - 1);
            }
            if (sum <= 0.0f) continue;
            tones++;
            whole += (sq - sum * sum / (float)CSI_ACF_T - 0.5f * step) / (float)(CSI_ACF_T - 1);
            for (int b = 0; b < CSI_LASTING_BLOCKS; b++) part[b] += partVar[b];
        }
        if (tones == 0) return out;
        out.var = whole / (float)tones;

        const float middle = fmaxf(fminf(part[0], part[1]), fminf(fmaxf(part[0], part[1]), part[2]));
        const float mean = (fmaxf(part[0], 0.0f) + fmaxf(part[1], 0.0f) + fmaxf(part[2], 0.0f)) / (float)CSI_LASTING_BLOCKS;
        out.lasting = mean > 0.0f && middle >= CSI_LASTING_SHARE * mean;

        for (int i = 1; i < steps; i++) {
            const float v = size[i];
            int j = i - 1;
            while (j >= 0 && size[j] > v) { size[j + 1] = size[j]; j--; }
            size[j + 1] = v;
        }
        const float usual = size[steps / 2];
        float above = 0.0f;
        for (int i = steps / 2; i < steps; i++) above += size[i] - usual;
        out.manySteps = above > 0.0f && size[steps - 1] + size[steps - 2] - 2.0f * usual <= CSI_STRONG_SHARE * above;
        return out;
    }

    float psiHistStats(float *spreadOut) const {
        uint16_t tmp[CSI_ACF_HIST];
        for (uint8_t i = 0; i < phlen; i++) tmp[i] = phist[i];
        for (uint8_t i = 1; i < phlen; i++) {
            uint16_t v = tmp[i];
            int16_t j = (int16_t)i - 1;
            while (j >= 0 && tmp[j] > v) { tmp[j + 1] = tmp[j]; j--; }
            tmp[j + 1] = v;
        }
        const float med = (float)tmp[phlen / 2] / CSI_ACF_QUANT - 1.0f;
        const float q1 = (float)tmp[phlen / 4] / CSI_ACF_QUANT - 1.0f;
        const float q3 = (float)tmp[(3 * phlen) / 4] / CSI_ACF_QUANT - 1.0f;
        float sp = (q3 - q1) / 1.349f;
        if (sp < CSI_ACF_MIN_SPREAD) sp = CSI_ACF_MIN_SPREAD;
        *spreadOut = sp;
        return med;
    }

    float sigHistStats(float *spreadOut) const {
        uint16_t tmp[CSI_ACF_HIST];
        for (uint8_t i = 0; i < shlen; i++) tmp[i] = shist[i];
        for (uint8_t i = 1; i < shlen; i++) {
            uint16_t v = tmp[i];
            int16_t j = (int16_t)i - 1;
            while (j >= 0 && tmp[j] > v) { tmp[j + 1] = tmp[j]; j--; }
            tmp[j + 1] = v;
        }
        const float med = (float)tmp[shlen / 2] / CSI_SIG_QUANT;
        const float q1 = (float)tmp[shlen / 4] / CSI_SIG_QUANT;
        const float q3 = (float)tmp[(3 * shlen) / 4] / CSI_SIG_QUANT;
        float sp = (q3 - q1) / 1.349f;
        if (sp < CSI_SIG_MIN_SPREAD) sp = CSI_SIG_MIN_SPREAD;
        *spreadOut = sp;
        return med;
    }

    float acfHistStats(float *spreadOut) const {
        uint16_t tmp[CSI_ACF_HIST];
        for (uint8_t i = 0; i < ahlen; i++) tmp[i] = ahist[i];
        for (uint8_t i = 1; i < ahlen; i++) {
            uint16_t v = tmp[i];
            int16_t j = (int16_t)i - 1;
            while (j >= 0 && tmp[j] > v) { tmp[j + 1] = tmp[j]; j--; }
            tmp[j + 1] = v;
        }
        const float med = (float)tmp[ahlen / 2] / CSI_ACF_QUANT - 1.0f;
        const float q1 = (float)tmp[ahlen / 4] / CSI_ACF_QUANT - 1.0f;
        const float q3 = (float)tmp[(3 * ahlen) / 4] / CSI_ACF_QUANT - 1.0f;
        float sp = (q3 - q1) / 1.349f;
        if (sp < CSI_ACF_MIN_SPREAD) sp = CSI_ACF_MIN_SPREAD;
        *spreadOut = sp;
        return med;
    }

    float histMedian() const {
        uint16_t tmp[CSI_FLOOR_HIST];
        for (uint8_t i = 0; i < hlen; i++) tmp[i] = hist[i];
        for (uint8_t i = 1; i < hlen; i++) {
            uint16_t v = tmp[i];
            int8_t j = (int8_t)i - 1;
            while (j >= 0 && tmp[j] > v) { tmp[j + 1] = tmp[j]; j--; }
            tmp[j + 1] = v;
        }
        return (float)tmp[hlen / 2] / CSI_FLOOR_QUANT;
    }

    bool update(const float *a, bool holdFloor, uint32_t dtUs) {
        if (warm < CSI_WARMUP_PKTS) {
            if (warm == 0) {
                for (int k = 0; k < CSI_NSUB; k++) { fast[k] = a[k]; slow[k] = a[k]; }
            } else {
                for (int k = 0; k < CSI_NSUB; k++) {
                    fast[k] += CSI_WARM_ALPHA * (a[k] - fast[k]);
                    slow[k] += CSI_WARM_ALPHA * (a[k] - slow[k]);
                }
            }
            warm++;
            return false;
        }

        for (int k = 0; k < CSI_NSUB; k++) fast[k] += CSI_FAST_ALPHA * (a[k] - fast[k]);

        float num = 0.0f;
        float den = 0.0f;
        for (int k = 0; k < CSI_NSUB; k++) {
            const float w = sqrtf(var[k]) + CSI_VAR_W_FLOOR;
            num += w * fabsf(fast[k] - slow[k]);
            den += w;
        }
        if (den <= 0.0f) return false;
        const float d = num / den;

        for (int k = 0; k < CSI_NSUB; k++) {
            const float dev = a[k] - slow[k];
            slow[k] += CSI_SLOW_ALPHA * dev;
            var[k] += CSI_VAR_ALPHA * (dev * dev - var[k]);
        }

        mad = d;

        float psiPos = 0.0f;
        float psiSq = 0.0f;
        float sigAcc = 0.0f;
        int nsig = 0;
        int nf = 0;
        int nvote = 0;
        if (dtUs != 0xFFFFFFFFu) {
            const int bi = (dtUs < 50000) ? 0 : (dtUs < 200000) ? 1 : (dtUs < 1000000) ? 2 : (dtUs < 3000000) ? 3 : 4;
            if (lagBkt[bi] < 0xFFFFFFFFu) lagBkt[bi]++;
        }
        const bool pairOk = acfPairs > 0 && prevValid;
        if (pairOk) acfW += CSI_ACF_ALPHA * (1.0f - acfW);
        const float inv = (acfW > 1e-6f) ? 1.0f / acfW : 0.0f;
        for (int k = 0; k < CSI_NSUB; k++) {
            const float G = a[k] * a[k];
            if (pairOk) {
                const float dG = G - prevG[k];
                mGG[k] += CSI_ACF_ALPHA * (G * prevG[k] - mGG[k]);
                mG[k] += CSI_ACF_ALPHA * (G - mG[k]);
                mG2[k] += CSI_ACF_ALPHA * (G * G - mG2[k]);
                mD2[k] += CSI_ACF_ALPHA * (dG * dG - mD2[k]);
                const float cG = mG[k] * inv;
                const float cG2 = mG2[k] * inv;
                {
                    const float tv = cG2 - cG * cG;
                    if (tv > 1e-12f) {
                        const float sv = tv - mD2[k] * inv * 0.5f;
                        sigAcc += (sv > 0.0f) ? sv : 0.0f;
                        nsig++;
                    }
                }
                const float m2 = cG * cG;
                const float v = cG2 - m2;
                if (v > 1e-12f) {
                    float p = (mGG[k] * inv - m2) / v;
                    if (p > 1.0f) p = 1.0f;
                    if (p < -1.0f) p = -1.0f;
                    if (p > 0.0f) {
                        psiPos += p;
                        psiSq += p * p;
                    }
                    nf++;
                    if (p > CSI_ACF_ETA_SUB) nvote++;
                }
            }
            prevG[k] = G;
        }
        if (acfPairs < 0xFFFFFFFFu) acfPairs++;
        prevValid = 1;
        acf = (psiPos > 1e-6f) ? (psiSq / psiPos) : 0.0f;
        sigVar = (nsig > 0) ? (sigAcc / (float)nsig) : 0.0f;
        vote = (nf > 0) ? ((float)nvote / (float)nf) : 0.0f;
        const float wpsi = windowPsi(a);
        psi = (wpsi > -1.5f) ? wpsi : 0.0f;
        psiValid = (nf > 0);

        if (!holdFloor &&
            ++asampCount >= CSI_ACF_SAMPLE_EVERY) {
            asampCount = 0;
            float aq = (acf + 1.0f) * CSI_ACF_QUANT;
            if (aq < 0.0f) aq = 0.0f;
            if (aq > 65535.0f) aq = 65535.0f;
            ahist[ahpos] = (uint16_t)aq;
            ahpos = (uint8_t)((ahpos + 1) % CSI_ACF_HIST);
            if (ahlen < CSI_ACF_HIST) ahlen++;
            acfFloor = acfHistStats(&acfSpread);
        }
        acfZ = (ahlen >= CSI_ACF_MIN_HIST) ? ((acf - acfFloor) / acfSpread) : 0.0f;

        if (holdFloor) {
            if (dtUs != 0xFFFFFFFFu && psiHoldUs < CSI_PSI_HOLD_MAX_US) psiHoldUs += dtUs;
        } else {
            psiHoldUs = 0;
        }
        const bool psiHoldExpired = (psiHoldUs >= CSI_PSI_HOLD_MAX_US);
        const bool psiBaseline = (phlen < CSI_ACF_MIN_HIST) ||
                                 (psi <= psiFloor + CSI_PSI_Z * psiSpread);
        if (psiValid && psiBaseline && (!holdFloor || psiHoldExpired) && ++psampCount >= CSI_ACF_SAMPLE_EVERY) {
            psampCount = 0;
            float pq = (psi + 1.0f) * CSI_ACF_QUANT;
            if (pq < 0.0f) pq = 0.0f;
            if (pq > 65535.0f) pq = 65535.0f;
            phist[phpos] = (uint16_t)pq;
            phpos = (uint8_t)((phpos + 1) % CSI_ACF_HIST);
            if (phlen < CSI_ACF_HIST) phlen++;
            psiFloor = psiHistStats(&psiSpread);
        }
        psiZ = (psiValid && psiHistReady()) ? ((psi - psiFloor) / psiSpread) : 0.0f;

        const bool sigBaseline = (shlen < CSI_ACF_MIN_HIST) ||
                                 (sigVar <= sigFloor + CSI_PSI_Z * sigSpread) ||
                                 psiHoldExpired;
        if (psiValid && sigBaseline && ++ssampCount >= CSI_ACF_SAMPLE_EVERY) {
            ssampCount = 0;
            float sq = sigVar * CSI_SIG_QUANT;
            if (sq < 0.0f) sq = 0.0f;
            if (sq > 65535.0f) sq = 65535.0f;
            shist[shpos] = (uint16_t)sq;
            shpos = (uint8_t)((shpos + 1) % CSI_ACF_HIST);
            if (shlen < CSI_ACF_HIST) shlen++;
            sigFloor = sigHistStats(&sigSpread);
        }
        sigZ = (psiValid && shlen >= CSI_ACF_MIN_HIST) ? ((sigVar - sigFloor) / sigSpread) : 0.0f;

        if (!holdFloor && ++sampCount >= CSI_FLOOR_SAMPLE_EVERY) {
            sampCount = 0;
            float q = d * CSI_FLOOR_QUANT;
            if (q > 65535.0f) q = 65535.0f;
            hist[hpos] = (uint16_t)q;
            hpos = (uint8_t)((hpos + 1) % CSI_FLOOR_HIST);
            if (hlen < CSI_FLOOR_HIST) hlen++;
            floorCache = histMedian();
        }
        floorMad = (hlen > 0) ? floorCache : d;
        if (floorMad < CSI_FLOOR_MIN) floorMad = CSI_FLOOR_MIN;

        score = mad / floorMad;
        if (scored < 0xFFFF) scored++;

        const float sd = score - scoreMean;
        scoreMean += CSI_SPREAD_ALPHA * sd;
        scoreVar += CSI_SPREAD_ALPHA * (sd * sd - scoreVar);
        return true;
    }
};
