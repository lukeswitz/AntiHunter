#include "meshcore_link.h"
#include "network.h"
#include "hardware.h"
#include <Preferences.h>
#include <string.h>
#include "lora_airtime.h"

extern Preferences prefs;

bool g_meshcoreTransport = false;
static bool s_handshakeSent = false;

static const uint8_t MC_APP2RADIO = 0x3C;
static const uint8_t MC_RADIO2APP = 0x3E;
static const uint8_t MC_CMD_APP_START = 0x01;
static const uint8_t MC_CMD_SEND_CHANNEL_TXT = 0x03;
static const uint8_t MC_CMD_GET_DEVICE_TIME = 0x05;
static const uint8_t MC_CMD_SYNC_NEXT = 0x0A;
static const uint8_t MC_RESP_OK = 0x00;
static const uint8_t MC_RESP_ERR = 0x01;
static const uint8_t MC_RESP_SELF_INFO = 0x05;
static const uint8_t MC_RESP_CONTACT_MSG = 0x07;
static const uint8_t MC_RESP_CHANNEL_MSG = 0x08;
static const uint8_t MC_RESP_CURR_TIME = 0x09;
static const uint8_t MC_RESP_CONTACT_MSG_V3 = 0x10;
static const uint8_t MC_RESP_CHANNEL_MSG_V3 = 0x11;
static const uint8_t MC_RESP_CHANNEL_DATA = 0x1B;
static const uint8_t MC_PUSH_MSG_WAITING = 0x83;
static const uint8_t MC_CHANNEL = 0;
static const uint16_t MC_MAX_PAYLOAD = 176;
static const uint16_t MC_MAX_TEXT = MC_MAX_PAYLOAD - 7;
static const uint16_t MC_RADIO_TEXT_LEN = 160;
static const uint16_t MC_DEFAULT_TEXT_CAP = 127;
static const uint16_t MC_SELF_INFO_NAME_OFS = 58;
static const uint32_t MC_REPLY_TIMEOUT_MS = 1000;
static const uint8_t MC_PEND_SLOTS = 8;
static const uint8_t MC_RETRY_SLOTS = 8;
static const uint32_t MC_RETRY_HOLD_MS = 600000;
static const uint32_t MC_BRIDGE_IDLE_MS = 10000;
static const char MC_CONT[] = " +";
static const uint16_t MC_CONT_LEN = sizeof(MC_CONT) - 1;

static volatile uint16_t s_textCap = MC_DEFAULT_TEXT_CAP;
static const uint16_t MC_SELF_INFO_FREQ_OFS = 48;
static uint16_t s_nameLen = 8;
static uint8_t s_sf = 0;
static uint8_t s_cr = 0;
static uint32_t s_bwHz = 0;
static volatile bool s_syncPending = false;
static bool s_linkUp = false;
static bool s_resync = true;

static const uint32_t MC_START_WAIT_MS = 3000;
static const uint8_t MC_START_TRIES = 2;
static const uint32_t MC_PROBE_SILENT_MS = 120000;
static bool s_mcHeard = false;
static bool s_textSeen = false;
static bool s_mtHeard = false;
static bool s_probed = false;
static uint8_t s_textRun = 0;
static uint8_t s_startTries = 0;
static uint32_t s_startAtMs = 0;
static uint32_t s_modeSinceMs = 0;

static bool s_inFrame = false;
static uint8_t s_hdrN = 0;
static uint16_t s_rxLen = 0;
static uint16_t s_rxN = 0;
static uint8_t s_rx[MC_MAX_PAYLOAD];

struct McPending {
    uint16_t len;
    uint8_t data[MC_MAX_PAYLOAD];
};
static McPending s_pend[MC_PEND_SLOTS];
static uint8_t s_pendHead = 0;
static uint8_t s_pendCount = 0;

struct McRetry {
    uint32_t hash;
    uint32_t ms;
};
static McRetry s_retry[MC_RETRY_SLOTS];

static void mcWriteFrame(const uint8_t *payload, uint16_t len) {
    if (len == 0 || len > MC_MAX_PAYLOAD) return;
    uint8_t hdr[3] = {MC_APP2RADIO, (uint8_t)(len & 0xFF), (uint8_t)(len >> 8)};
    Serial1.write(hdr, 3);
    Serial1.write(payload, len);
    Serial1.flush();
}

static bool mcAssemble(uint8_t c) {
    if (!s_inFrame) {
        if (c == MC_RADIO2APP) { s_inFrame = true; s_hdrN = 0; s_rxLen = 0; s_rxN = 0; s_textRun = 0; }
        else if (c == '\n' || c == '\r') { if (s_textRun >= 4) s_textSeen = true; s_textRun = 0; }
        else if (c >= 0x20 && c < 0x7F) { if (s_textRun < 255) s_textRun++; }
        else s_textRun = 0;
        return false;
    }
    if (s_hdrN < 2) {
        if (s_hdrN == 0) s_rxLen = c; else s_rxLen |= ((uint16_t)c) << 8;
        s_hdrN++;
        if (s_hdrN == 2 && (s_rxLen == 0 || s_rxLen > MC_MAX_PAYLOAD)) s_inFrame = false;
        return false;
    }
    s_rx[s_rxN++] = c;
    if (s_rxN < s_rxLen) return false;
    s_inFrame = false;
    s_mcHeard = true;
    if (!s_linkUp) { s_linkUp = true; s_resync = true; }
    return true;
}

static void mcPendClear() {
    s_pendHead = 0;
    s_pendCount = 0;
    s_inFrame = false;
    s_linkUp = false;
    s_resync = true;
}

static void mcPendPush(const uint8_t *data, uint16_t len) {
    if (s_pendCount == MC_PEND_SLOTS) {
        s_pendHead = (s_pendHead + 1) % MC_PEND_SLOTS;
        s_pendCount--;
    }
    McPending &f = s_pend[(s_pendHead + s_pendCount) % MC_PEND_SLOTS];
    f.len = len;
    memcpy(f.data, data, len);
    s_pendCount++;
}

static bool mcPendPop(McPending &out) {
    if (s_pendCount == 0) return false;
    out = s_pend[s_pendHead];
    s_pendHead = (s_pendHead + 1) % MC_PEND_SLOTS;
    s_pendCount--;
    return true;
}

static bool mcWanted(uint8_t code) {
    return code == MC_RESP_SELF_INFO || code == MC_RESP_CONTACT_MSG || code == MC_RESP_CHANNEL_MSG ||
           code == MC_RESP_CONTACT_MSG_V3 || code == MC_RESP_CHANNEL_MSG_V3 || code == MC_RESP_CHANNEL_DATA ||
           code == MC_PUSH_MSG_WAITING;
}

static uint32_t mcHash(const char *text, uint16_t len) {
    uint32_t h = 2166136261u;
    for (uint16_t i = 0; i < len; i++) {
        h ^= (uint8_t)text[i];
        h *= 16777619u;
    }
    return h;
}

static int mcAwait(uint8_t want, uint8_t &err) {
    const uint32_t start = millis();
    while (millis() - start < MC_REPLY_TIMEOUT_MS) {
        while (Serial1.available()) {
            if (!mcAssemble((uint8_t)Serial1.read())) continue;
            const uint8_t code = s_rx[0];
            if (want == MC_RESP_OK && (code == MC_RESP_OK || code == MC_RESP_ERR)) {
                err = (s_rxLen > 1) ? s_rx[1] : 0;
                return code;
            }
            if (code == want) return code;
            if (mcWanted(code)) mcPendPush(s_rx, s_rxLen);
        }
        vTaskDelay(1);
    }
    return -1;
}

static void mcResync() {
    const uint8_t query = MC_CMD_GET_DEVICE_TIME;
    mcWriteFrame(&query, 1);
    uint8_t err = 0;
    if (mcAwait(MC_RESP_CURR_TIME, err) == MC_RESP_CURR_TIME) s_resync = false;
    else s_linkUp = false;
}

static void mcSendAppStart() {
    const char *app = "AntiHunter";
    uint16_t al = (uint16_t)strlen(app);
    uint8_t buf[8 + 16];
    uint16_t n = 0;
    buf[n++] = MC_CMD_APP_START;
    for (int i = 0; i < 7; i++) buf[n++] = 0x00;
    memcpy(buf + n, app, al);
    n += al;
    mcWriteFrame(buf, n);
    const uint8_t sync = MC_CMD_SYNC_NEXT;
    mcWriteFrame(&sync, 1);
}

static uint32_t mcEpoch() {
    return getEventTimestamp();
}

static int mcRetryFind(uint32_t h, uint32_t now) {
    for (int i = 0; i < MC_RETRY_SLOTS; i++) {
        if (s_retry[i].hash == h && now - s_retry[i].ms < MC_RETRY_HOLD_MS) return i;
    }
    return -1;
}

static void mcHandleSendReply(int code, uint8_t err, const char *text, uint16_t len) {
    if (code < 0) {
        s_linkUp = false;
        s_resync = true;
        return;
    }
    const uint32_t now = millis();
    const uint32_t h = mcHash(text, len);
    int slot = mcRetryFind(h, now);
    if (code == MC_RESP_OK) {
        if (slot >= 0) s_retry[slot].hash = 0;
        return;
    }
    String part;
    part.reserve(len);
    for (uint16_t i = 0; i < len; i++) part += text[i];
    if (slot >= 0) {
        s_retry[slot].hash = 0;
        Serial.printf("[MC] Radio rejected send again (err=%u), dropped: %.40s\n", (unsigned)err, part.c_str());
        return;
    }
    for (slot = 0; slot < MC_RETRY_SLOTS; slot++) {
        if (s_retry[slot].hash == 0 || now - s_retry[slot].ms >= MC_RETRY_HOLD_MS) break;
    }
    if (slot == MC_RETRY_SLOTS) {
        Serial.printf("[MC] Radio rejected send (err=%u), no retry slot, dropped: %.40s\n", (unsigned)err, part.c_str());
        return;
    }
    s_retry[slot].hash = h;
    s_retry[slot].ms = now;
    Serial.printf("[MC] Radio rejected send (err=%u), queued again: %.40s\n", (unsigned)err, part.c_str());
    meshEnqueue(part);
}

static void mcSendChannelText(const char *text, uint16_t tlen) {
    if (tlen > MC_MAX_TEXT) tlen = MC_MAX_TEXT;
    if (s_linkUp && s_resync) mcResync();
    const uint32_t ts = mcEpoch();
    uint8_t buf[7 + MC_MAX_TEXT];
    uint16_t n = 0;
    buf[n++] = MC_CMD_SEND_CHANNEL_TXT;
    buf[n++] = 0x00;
    buf[n++] = MC_CHANNEL;
    buf[n++] = (uint8_t)(ts);
    buf[n++] = (uint8_t)(ts >> 8);
    buf[n++] = (uint8_t)(ts >> 16);
    buf[n++] = (uint8_t)(ts >> 24);
    memcpy(buf + n, text, tlen);
    n += tlen;
    mcWriteFrame(buf, n);
    if (!s_linkUp) return;
    uint8_t err = 0;
    const int code = mcAwait(MC_RESP_OK, err);
    mcHandleSendReply(code, err, text, tlen);
}

void meshcoreWriteText(const String &msg) {
    if (!s_handshakeSent) { mcSendAppStart(); s_handshakeSent = true; }
    const uint16_t cap = s_textCap;
    const uint16_t len = msg.length();
    const char *p = msg.c_str();
    const String id = getNodeId() + ": ";
    const bool hasId = msg.startsWith(id);
    uint16_t start = 0;
    bool first = true;
    while (start < len) {
        const uint16_t pre = (!first && hasId) ? id.length() : 0;
        const uint16_t room = (cap > pre) ? cap - pre : 1;
        uint16_t end = (len - start > room) ? start + room : len;
        bool spaceCut = false;
        if (end < len) {
            const uint16_t minCut = start + ((first && hasId) ? id.length() : 0);
            uint16_t cut = end;
            while (cut > minCut && p[cut] != '\n') cut--;
            if (cut == minCut) {
                cut = (end - minCut > MC_CONT_LEN) ? end - MC_CONT_LEN : end;
                while (cut > minCut && p[cut] != ' ') cut--;
                spaceCut = cut > minCut;
            }
            if (cut > minCut) end = cut;
        }
        uint16_t next = end;
        while (next < len && (p[next] == '\n' || p[next] == ' ')) next++;
        String part = pre ? id : String();
        part += msg.substring(start, end);
        if (spaceCut && next < len) part += MC_CONT;
        mcSendChannelText(part.c_str(), part.length());
        start = next;
        first = false;
    }
}

uint16_t meshcoreTextCap() {
    return s_textCap;
}

static bool mcSendCmd1(uint8_t code) {
    if (serial1Mutex && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
        mcWriteFrame(&code, 1);
        xSemaphoreGive(serial1Mutex);
        return true;
    }
    return false;
}

static void mcRequestNext() {
    s_syncPending = !mcSendCmd1(MC_CMD_SYNC_NEXT);
}

void meshcorePoll() {
    if (s_syncPending) mcRequestNext();
}

static void mcSetCapFromSelfInfo(const uint8_t *d, uint16_t len) {
    if (len < MC_SELF_INFO_NAME_OFS) return;
    const uint16_t nameLen = len - MC_SELF_INFO_NAME_OFS;
    uint16_t cap = (nameLen + 2 < MC_RADIO_TEXT_LEN) ? MC_RADIO_TEXT_LEN - (nameLen + 2) : 1;
    if (cap > MC_MAX_TEXT) cap = MC_MAX_TEXT;
    s_textCap = cap;
    s_nameLen = nameLen;
    uint32_t freq, bw;
    memcpy(&freq, d + MC_SELF_INFO_FREQ_OFS, 4);
    memcpy(&bw, d + MC_SELF_INFO_FREQ_OFS + 4, 4);
    s_sf = d[MC_SELF_INFO_FREQ_OFS + 8];
    s_cr = d[MC_SELF_INFO_FREQ_OFS + 9];
    s_bwHz = bw;
    Serial.printf("[MC] Radio answered, text limit %u bytes, %lu.%03lu MHz BW %lu.%lu kHz SF%u CR4/%u, full frame %u ms on air\n",
                  (unsigned)cap, (unsigned long)(freq / 1000), (unsigned long)(freq % 1000), (unsigned long)(bw / 1000),
                  (unsigned long)(bw % 1000 / 100), (unsigned)s_sf, (unsigned)s_cr, (unsigned)meshcoreAirtimeMs(cap));
}

uint32_t meshcoreAirtimeMs(uint16_t textLen) {
    const uint32_t plain = 5 + s_nameLen + 2 + textLen;
    const uint32_t bytes = 2 + 1 + 2 + ((plain + 15) / 16) * 16;
    return loraAirtimeMs(bytes, s_sf, s_bwHz, s_cr, s_sf <= 8 ? 32 : 16);
}

void meshcoreLoadPref() {
    g_meshcoreTransport = prefs.getBool("meshcoreTx", false);
    s_handshakeSent = false;
    s_mcHeard = false;
    s_textSeen = false;
    s_mtHeard = false;
    s_probed = false;
    s_textRun = 0;
    s_startTries = 0;
    s_modeSinceMs = millis();
}

void meshcoreSetTransport(bool on) {
    g_meshcoreTransport = on;
    s_mcHeard = false;
    s_textSeen = false;
    s_textRun = 0;
    s_startTries = on ? 1 : 0;
    s_startAtMs = millis();
    s_modeSinceMs = millis();
    prefs.putBool("meshcoreTx", on);
    lastSaveTime = 0;
    saveConfiguration();
    s_handshakeSent = false;
    if (serial1Mutex && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        mcPendClear();
        if (on) {
            mcSendAppStart();
            s_handshakeSent = true;
        }
        xSemaphoreGive(serial1Mutex);
    }
}

void meshcoreNoteText() {
    s_mtHeard = true;
}

static void mcSwitch(bool on, const char *why) {
    if (!on) s_probed = true;
    meshcoreSetTransport(on);
    Serial.printf("[MESH] Radio link set to %s: %s\n", on ? "MeshCore" : "Meshtastic", why);
}

void meshcoreAutoTick() {
    const uint32_t now = millis();
    if (g_meshcoreTransport) {
        if (s_mcHeard) return;
        if (s_textSeen) { mcSwitch(false, "the radio sent Meshtastic text"); return; }
        if (s_startTries == 0 && s_handshakeSent) { s_startTries = 1; s_startAtMs = now; }
        if (s_startTries && now - s_startAtMs < MC_START_WAIT_MS) return;
        if (s_startTries >= MC_START_TRIES) { mcSwitch(false, "no MeshCore answer"); return; }
        if (!serial1Mutex || xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
        mcSendAppStart();
        s_handshakeSent = true;
        xSemaphoreGive(serial1Mutex);
        s_startTries++;
        s_startAtMs = now;
        return;
    }
    if (s_mtHeard || s_probed || now - s_modeSinceMs < MC_PROBE_SILENT_MS) return;
    if (!serial1Mutex || xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    s_probed = true;
    mcPendClear();
    mcSendAppStart();
    uint8_t err = 0;
    const bool mc = mcAwait(MC_RESP_SELF_INFO, err) == MC_RESP_SELF_INFO;
    if (mc) mcPendPush(s_rx, s_rxLen);
    xSemaphoreGive(serial1Mutex);
    if (!mc) {
        Serial.printf("[MESH] Radio link stays Meshtastic: no MeshCore answer\n");
        return;
    }
    g_meshcoreTransport = true;
    s_handshakeSent = true;
    s_mcHeard = true;
    s_modeSinceMs = now;
    prefs.putBool("meshcoreTx", true);
    lastSaveTime = 0;
    saveConfiguration();
    Serial.printf("[MESH] Radio link set to MeshCore: the radio answered\n");
}

void meshcoreFeedByte(uint8_t c) {
    if (mcAssemble(c) && mcWanted(s_rx[0])) mcPendPush(s_rx, s_rxLen);
}

void meshcoreBridge(const uint8_t *pre, size_t n0) {
    if (!serial1Mutex || xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(2000)) != pdTRUE) return;
    Serial1.write(pre, n0);
    uint8_t buf[64];
    uint32_t last = millis();
    while (millis() - last < MC_BRIDGE_IDLE_MS) {
        int n = Serial.available();
        if (n > 0) {
            n = Serial.readBytes(buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf));
            Serial1.write(buf, n);
            last = millis();
        }
        n = Serial1.available();
        if (n > 0) {
            n = Serial1.readBytes(buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf));
            Serial.write(buf, n);
        }
        vTaskDelay(1);
    }
    mcPendClear();
    s_handshakeSent = false;
    xSemaphoreGive(serial1Mutex);
}

static bool mcHandleFrame(const McPending &f, String &outText) {
    const uint8_t code = f.data[0];
    if (code == MC_RESP_SELF_INFO) {
        mcSetCapFromSelfInfo(f.data, f.len);
        return false;
    }
    if (code == MC_PUSH_MSG_WAITING || code == MC_RESP_CONTACT_MSG || code == MC_RESP_CONTACT_MSG_V3 ||
        code == MC_RESP_CHANNEL_DATA) {
        mcRequestNext();
        return false;
    }
    if (code == MC_RESP_CHANNEL_MSG || code == MC_RESP_CHANNEL_MSG_V3) {
        const uint16_t chOfs = (code == MC_RESP_CHANNEL_MSG) ? 1 : 4;
        const uint16_t txtOfs = (code == MC_RESP_CHANNEL_MSG) ? 8 : 11;
        mcRequestNext();
        if (f.len <= txtOfs || f.data[chOfs] != MC_CHANNEL) return false;
        outText = "";
        for (uint16_t i = txtOfs; i < f.len; i++) outText += (char)f.data[i];
        const int sep = outText.indexOf(": ");
        if (sep >= 0) outText.remove(0, sep + 2);
        return outText.length() > 0;
    }
    return false;
}

bool meshcoreNextText(String &outText) {
    McPending f;
    for (;;) {
        bool got = false;
        if (serial1Mutex && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
            got = mcPendPop(f);
            xSemaphoreGive(serial1Mutex);
        }
        if (!got) return false;
        if (mcHandleFrame(f, outText)) return true;
    }
}
